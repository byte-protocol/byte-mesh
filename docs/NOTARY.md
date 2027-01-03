# Confirmers with a stake: an online payment is secure only when it is certified

Owner's decision 14.12.2026 («When you pay online, it must be confirmed. You must not be able to cheat, it
must not happen in the first place. Offline is trust.») and («Okay, build it.»). It supersedes «no confirmers»
(10.12.) and «no blockchain» (14.12.): there are still no blocks and no global order of payments, but there ARE
confirmers, and their certificate is the only thing that makes an online payment **secure**. Offline payments among own
devices and contacts stay the trust class of 14.12. (shown apart, not spendable until certified).

Code: `mesh/notary.py` (statements, committee, votes, certificates, equivocation), `mesh/balance.py` (stakes, locked
money, `vote_for`, `accept(cert=…)`, `take_cert`, checkpoints), `mesh/node.py` (messages, `collect_cert`, `/api/stake`),
`mesh/reward.py` (confirmers' share). Layer: **4, ledger** (`mesh/layers.py`, byte `docs/LAYERS.md`). Tests:
`tests/test_notary.py` (14, unit), `tests/test_notary_nodes.py` (6, real nodes on 127.0.0.1). App: byte-app `ui/stake.js`.

## In one minute

| Step | What happens | Where |
|---|---|---|
| Stake | A holder locks BYTE of its secure balance with a signed statement (`sign_stake`): not available, not covering a payment. Smallest stake 1.00 BYTE. Every other ledger admits the statement only when the account's **certified** money there covers it (base, own derivation, certificates; task 3812). Unlocking is a second statement; the money is free after **21 days** (`UNBOND_S`), counted on every node from the moment it first saw the unlock (`notary.free_at`, task 3812) | `Ledger.stake`, `unstake`, `locked`, `_stake_cover`; app Wallet > «Confirmers» |
| Committee | Per **epoch** (10 minutes, `EPOCH_S`): every account whose latest statement was made in an EARLIER epoch and is not unlocking, minus slashed confirmers. Weight = stake, nothing else. Everybody derives the same committee from the same statements, so a change of the confirmer list takes effect at the next epoch for everyone | `Ledger.committee(epoch)`, `notary.build_committee` |
| Vote | The payer's node floods a `vote_ask` (free control message, 4 hops). A confirmer signs «slot (payer, number) holds commitment C» **at most once per slot**: only if the receipt is well formed, the payer is not blocked, its list holds no other version of the slot and the payer is covered. Voting records that version (first version wins = voted once) | `Ledger.vote_for`, `node._vote_ask` |
| Certificate | Votes of confirmers holding **more than 2/3** of the committee's weight. It travels with the payment (`cert` in the payment onion) and by gossip (`cert` messages, pages on connect). The recipient checks only signatures against the committee of the certificate's epoch, which it derives itself, and from the network takes only an epoch at most `CERT_FRESH_EPOCHS` (12 = 2 h) back and not below its checkpoint (task 3812); a certificate makes the payment **secure at once**, also without witnesses. A slot certified here is never replaced by another certified version | `notary.make_cert`, `check_cert`, `Ledger.accept(cert)`, `take_cert`, `_cert_for` |
| Without one | The payment is an **offline payment** (as before): listed apart, not spendable. The recipient asks the confirmers itself (`_certify_waiting`, online tick) until a certificate arrives | `node._accept_payment` |
| Double spend | Two versions of one slot split the votes; no version reaches 2/3 while the attacker holds less than 1/3 of the stake. A confirmer that signs both versions produces a self-contained proof (`equivocation`): its stake is **slashed** (locked forever, weight 0 from the next epoch), the proof spreads like fraud proofs | `Ledger.take_slash`, `node._take_vote` |
| Checkpoint | Every epoch (90 s in) the confirmers vote on a digest of the **certified state**: per account incoming, outgoing, next number (the first gap above the base, so a waiting offline payment never cuts its payer off), plus stake statements and slashes; every account, never cut (a body too big for one frame is not built, task 3812). With more than 2/3 on one digest the checkpoint is adopted: the receipts before it are **deleted** on every device (who paid whom disappears, balances stay), a receipt older than it is a replay | `Ledger.checkpoint_body`, `vote_checkpoint`, `adopt_checkpoint`, `node._checkpoint_round` |
| Reward | Stakers earn **20 %** of every round's reward (`reward.STAKE_PERMILLE`), split by stake (role `confirm`); the relays get 80 % by drawn wage traffic (`docs/REWARD.md` §9). Staking with 0 is allowed (taking part, no vote weight). Votes themselves cost nothing: a fee per vote would make every relay invoice spawn a new invoice | `reward.rule_receipts(notaries=…)`, `reward.pots`, `notary.stake_weights` |
| Startup | While nobody holds a stake (committee weight 0) the ledger keeps the older rule (K witnesses, `mesh/witness.py`). The first stake switches the network to certificates | `Ledger.committee_active` |

## Messages (all free, layer 2 control channel)

| Type | Content | Who |
|---|---|---|
| `stake` | `{recs: [statement]}` | on connect (all), after every lock/unlock, forwarded when new |
| `stake_ack` | `{parked: [[account, t]], taken: [[account, t]]}` (up to 64 each) | the receiver of a `stake` message, back to its sender only (0.157, task a256): which of the statements wait here for their money (parked in `stake_wait`: valid, but the account's money is not in the list this node holds) and which count. A node whose own current statement is parked by a neighbour remembers that per link (`not_counted_by` in `/api/stake`, the event «… does not count your stake»), so a staker on an island or a fork learns that the network pays it nothing instead of reading «100 % of all stakes». Older nodes ignore the type |
| `vote_ask` | `{qid, receipt}` or `{qid, cp: epoch}`, `ttl`; for a round (`docs/REWARD.md` §13, §19): `{qid, rc: round, body, slot, pv, reveals, tickets, stakes}` for prevotes, plus `polka` for the binding votes; `{qid, rc}` alone asks for a held certificate | the collector (payer, recipient, or a confirmer for the checkpoint; the proposer of a round's slot); every node forwards once per `qid` |
| `vote` | `{qid, vote}` | a confirmer, back along the return link of the `qid` (for a round: a prevote `rp:<round>/<slot>` or a vote `rc:<round>/<slot>`, `notary.round_rid`) |
| `cert` | `{list: [certificate]}` | whoever built or learned one; pages on connect |
| `slashes` | `{list: [equivocation proof]}` | whoever made or learned one; on connect |
| `checkpoint` | `{cert}` | whoever adopted one; on connect; as the answer to `checkpoint_ask` |
| `checkpoint_ask` | `{since, have}` (since task 909d; bare before) | a node that holds no checkpoint yet, to every neighbour, once per 120 s (0.98, task 5874); `since` = the round up to which it holds every round certificate from round 0, `have` = the rounds above it that it holds: the neighbour answers with its checkpoint AND the certificates it lacks out of its archive `rounds_certs.jsonl` (`rounds.archived`, oldest first, 256 per ask, as `round` messages with `hist: true`, which the asker does not pass on) |

API: `POST /api/stake {amount}` locks, `{unlock: true}` unlocks; `GET /api/stake` = my stake, the committee (weights,
largest share), the checkpoint, and since 0.157 (task a256) the stake view of THIS device named: `stakers_seen` (accounts in
the committee this device derives), `parked_foreign` (`accounts`, `amount_text`: other accounts whose statements wait here
for money this device does not list), `alone` (the committee holds only me while others claim a stake: an island, not the
network), `not_counted_by` (names of linked neighbours that park my statement, from `stake_ack`), `neighbours`; `share` is
never 0 for a weight above 0 (65 million BYTE against 4.37 ZB are 1.5e-14, the app says «< 1 %»). `pending_in` items carry
`note` (what the payment waits for: the payer's missing history, no cover, the certificate), `from_name`, `from_linked`; `/api/status` `stake` (same), `/api/pay` answers `stat.cert` (votes in the certificate)
and `stat.cert_ms` (time to collect it); events `received` / `sent` carry `cert`. Every stake number has an exact text
twin for the app (`locked_text`, `amount_text`, `available_text`, per lot `amount_text`): above 2^53 units JSON hands
a float («2.0955e+22» for 209.55 EB) and the app's History once read «0.02 B of it locked» (task 909d, G1).

## Measured on real devices (14.12.2026, 0.39)

PC (Genesis profile), the laptop and phone A on build 6aa8e78/03f52b0, star over Wi-Fi with the PC in the middle. Stakes: PC 1,000,000 BYTE (from ), the laptop and phone A 1,000 BYTE each (from ). Payments of 1 BYTE, `relays: 0`.

| Run | Confirmers | Certified | Certified payments/s | Votes per certificate | Collecting the certificate (mean / max) | Whole payment (mean / max) |
|---|---|---|---|---|---|---|
| PC -> the laptop, 4 parallel | 1 (PC) | 40 of 40 | **48.5** | 1 | 2 ms / 4 ms | 78 ms / 126 ms |
| PC -> the laptop, 4 parallel | 3 (PC 99.8 %) | 40 of 40 | **25.3** | 1 (the PC alone holds more than 2/3) | 2 ms / 3 ms | 145 ms / 235 ms |
| the laptop -> PC, 2 parallel | 3 | 20 of 20 | **7.8** | 2-3 | 116 ms / 201 ms | 256 ms / 452 ms |
| phone A -> PC, 2 parallel | 3 | 10 of 10 | **7.0** | 2-3 | 32 ms / 52 ms | 278 ms / 342 ms |

No payment stayed offline. The two start payments made before the committee existed turned secure by the recipients' own ask at the epoch boundary; the checkpoint of epoch 2995473 was certified by the PC and adopted on the laptop and phone A (42 receipts kept, older deleted). Scripts: (internal test notes), `8d98_last.py`; table: (internal test notes).

## Honest limits

- **Startup phase.** The first staker holds 100 % of the stake and confirms alone; secure against a single actor only once
 nobody holds more than 1/3. The app shows the largest share (`largest_share`).
- **Committee from gossip.** Stake statements travel by gossip; a node that misses one derives a different committee for
 that epoch and may refuse a valid certificate (delay, never a false «secure»). Since task 3812 a statement is covered
 by the account's CERTIFIED money at the node (base, own derivation, certificates, `Ledger._stake_cover`), no longer by
 receipts heard by gossip; a late certificate can still make two nodes disagree about one statement for a while
 (`stake_wait`, `retry_stakes` bring it in when the certificate arrives).
- **Coverage from the list.** A confirmer judges a PAYMENT's coverage by its own list, which includes receipts heard by
 gossip without a certificate (chains A→B→C). A double spend of A against B is a fraud proof that blocks A; B→C stays
 certified. (Stakes are the exception since task 3812: certified money only, see above.)
- **Checkpoint body in one frame.** The body carries every account; a body above `balance.CP_BODY_BYTES_MAX` (3 MB,
 about 35,000 accounts) is not built at all (`checkpoint_body` returns None, `/api/status` `stake.cp_refused` says why)
 instead of cutting accounts as before 3812 (`CP_ACCOUNTS_MAX` = 100,000, a silent cap). Until the body is paged
 (follow-up: a body in pages with one digest over the pages, or per account range) a network above that size has no new
 checkpoint; nothing is lost, the receipts simply stay in the lists.
- **Certificates older than two hours.** A certificate from the network counts only for an epoch at most
 `notary.CERT_FRESH_EPOCHS` (12 = 2 h) back and not below the adopted checkpoint; a node that was away longer refuses
 the older certificates its neighbours hand it, keeps the receipts (gossip) and asks the current committee again for
 the payments to itself (`unchecked_to_me`, `node._ask_certs_for_waiting`); for receipts to others the next checkpoint it
 adopts settles them. Delay, never a false «secure».
- **Checkpoint convergence.** The confirmers must derive the same digest; certificates still in flight at the epoch
 boundary make them differ, then that epoch simply has no checkpoint (event «do not agree»). A node that adopts a
 checkpoint while a payment is in flight keeps the payment (first gap rule).
- **Fewer than two devices known: nothing final (0.179, task 0242).** A node whose checkpoint committee remembers
 fewer than `notary.MIN_PLACES` = 2 chip places (`CheckpointCommittee.lone`) gives no checkpoint vote
 (`Ledger.vote_checkpoint`) and collects none (`Node._checkpoint_round`, History «No checkpoint for epoch … from here:
 1 chip place(s) known»); with exactly one remembered place its committee passes no certificate either (the quorum
 «1 of 1» let a never-linked phone checkpoint itself on 31.12.2026). Rounds the same: a lone round committee never
 reaches its threshold of two places, and the stakers certify no round any more (docs/REWARD.md §39).
- **Weak subjectivity.** A brand-new device cannot check the deleted past. It takes its first checkpoint on trust from
 an OWN device only (always, while it holds none), and from then on checks every later one against the committee it
 derives. Everybody else, contacts included, is checked from the first checkpoint on; a node without an own device at
 hand mints the history from its neighbours' archives (next point) and needs no trust. Until 0.129 a contact
 (`may_talk`) was trusted too while nothing secure of the node's own was in its list (`Ledger.unanchored`): a
 checkpoint body carries the stake statements, so the committee itself came from the contact, and a merchant whose QR
 a new user scanned could hand the fresh node a committee of himself (security audit 6373, C3; closed in task 3812,
 `tests/test_security_3812_node.py`). Until 0.97 the
 rule was «nothing but the genesis in the list»: phone A (fresh install, 22.12.2026, task 5874) had derived six round
 rewards of another account before the PC's checkpoint arrived, counted as «not brand-new», built its committee from
 that little (the PC's stake was not covered there, so the PC was no confirmer for it) and so refused every
 checkpoint and every certificate the PC signed; its payments from the PC's TPM purse stayed «Offline payment · not
 confirmed» for 15 hours. Now the first checkpoint from the own device is taken, a node without one asks for it
 (`checkpoint_ask`), and right after it the waiting stakes, payments and certificates are looked at
 (`node._after_first_checkpoint`). Tests: `tests/test_fresh_node_checkpoint.py` (8).
- **A stranger needs no trust: it mints the history (task 909d, 23.12.2026).** A node that is nobody's own device and
 nobody's contact takes no checkpoint on trust, and up to 0.104 it could never check one either: on the main network every
 BYTE is a round reward, rule receipts never travel, a stake is covered only by rewards the node derived itself, and a
 neighbour handed a new link only the certificates after its own checkpoint (`rounds.on_link`, the first checkpoint comes
 10 minutes after the start). So the Notebook (22.12.2026, 12:00) sat at 1 of 201 receipts, and a stranger's committee
 never matched: no checkpoint, no payment certificate, and a body of a round with other stakes than everybody's (with
 several strangers holding chip places the places' committee of `docs/REWARD.md` §19 could not form). Now a node without
 a checkpoint names in `checkpoint_ask` what it holds (`since`, `have`) and the neighbour sends the certificates it lacks
 from its archive, from round 0 on (`rounds.archived`); the node mints every round from them exactly like Bitcoin's
 initial block download verifies every block (each certificate carries at least two thirds of the round's chip places,
 their reveals and attestations), the stakes become covered, `retry_stakes` admits them, the committee matches, and the
 next checkpoint passes `adopt_checkpoint`'s committee check. Nothing is taken on trust; the own-device shortcut
 stays for a device that wants its base at once (the contact shortcut is gone since 0.130, C3 above). Limits: a neighbour can only hand over what it archived itself (a node
 that joined late asks several neighbours; the first-generation nodes hold everything from round 0); the archive grows by
 one certificate per round (about 144 a day). Test: `tests/test_late_stranger.py` (A and B mint, A stakes its rewards and
 certifies the checkpoint, S joins as a stranger afterwards and ends with the same base and checkpoint, no «taken on trust»).
- **Stale stake statements after a checkpoint (0.99, task 5874).** A statement is admitted when the account's list
 balance covers it; a checkpoint can delete the receipts that covered it (phone A: the round rewards it had derived
 for the «Phone A» phone's forked account, 19.4 EB of stake nobody else ever saw) while the statement stayed, so its
 committee was {PC 56 %, Phone A 44 %} and no certificate of the PC alone passed there. Now `Ledger._recheck_stakes`
 runs the admission test again on base + list after every checkpoint (and at start with a saved one); an uncovered
 statement is parked in `stake_wait` and returns when its money shows up. No new attack surface: the list this runs on
 is the certified state (more than 2/3 of the stake fixed every staker's coverage in it) or the first checkpoint
 taken on trust (the assumption that already covers the whole base); a staker whose money is in that state stays.
 Display: `pending_in` says `why: "uncovered"` for a waiting payment whose payer base + list do not cover (the same
 test as `vote_for`), the node says so once per receipt; the payment stays in the slot. Relaying for that payer stops
 while such a receipt waits (task 604e, after 0.128, the owner's yes to the open BYTE questions of 24.12.): see
 [`PRICING.md`](PRICING.md) «Uncovered payments do not pay down». Tests: `tests/test_fresh_node_checkpoint.py` `StaleStake` (4).
- **Flooding.** Vote requests flood 4 hops; fine for a mesh of tens of devices, not for millions. Next stage: bundle small
 payments (running sum per link, report 1e49) and split the confirmers by account range (sharding), see below.
- **Round reward in the node.** The 20 % staker share is in the rule (`reward.py`); since 0.64 the rounds run in the node
 (`mesh/rounds.py`) and since 0.74/da90 every round is certified by its chip places (`docs/REWARD.md` §13, §19). What is
 still open: a certified round is lost when nobody certifies it before the next stake checkpoint (§22), and the committee
 of this file has a liveness rule only in a network whose genesis name carries `stake:live` (0.112, task 4616, see
 «A stake must stay alive» below and `REWARD.md` §25); in the networks before it a staker that disappears keeps its
 weight for ever.
- **Back-dated stake statements.** A statement carries its own time `t`; a node cannot tell a late honest statement from a
 back-dated one. Covered by the holder's certified balance (no weight from nothing), but such a statement can join this
 epoch's committee early at some nodes and makes the checkpoint digests differ (that epoch then has no checkpoint: pruning
 waits, never a false «secure»). A back-dated UNLOCK frees nothing early since task 3812: the 21 days run from the first
 sight at each node (`notary.free_at`).
- **Confirmers away.** Once anybody holds a stake, only a certificate makes an online payment secure. If the confirmers
 holding more than 1/3 of the stake are switched off or cut off, every online payment waits as an offline payment until
 they are back (no fallback to the witnesses: that would hand an attacker who cuts a victim off the weaker rule). Today
 the PC holds 99.8 % of the stake: PC off = nothing certified. Fallback or not is the owner's decision.
- **Rust core.** Unchanged (`byte/src/balance.rs` knows no confirmers); the devices run the Python node.

## Fixed in the night shift of 15.12.2026 (task 096e)

| Gap | Before | Now | Test |
|---|---|---|---|
| Forged checkpoint smuggles a stake | `adopt_checkpoint` took the stake statements of the body WITHOUT coverage before it checked the certificate: a stranger without money sent a forged checkpoint with its own (back-dated) stake of 10^9 BYTE; the checkpoint was refused, the stake stayed and outweighed the whole committee (own certificates, own checkpoints) | the certificate is checked against the statements this node already holds; the body's stakes count only after that | `test_forged_checkpoint_cannot_smuggle_a_stake` |
| Unlock shorter than 21 days | `check_stake` took any `until` after `t`: an unlock with `until = t + 1` freed the stake at once, before a proof of a double vote could arrive | an unlock is valid only with `until = t + UNBOND_S` | `test_unlock_cannot_shorten_the_21_days` |
| Honest confirmer slashed from outside | a confirmer voted on the checkpoint of ANY epoch it was asked for and kept its record only for the 64 highest epochs: 64 asks for far epochs pushed out this epoch's record, a back-dated stake changed the body, a second ask got a second digest = equivocation proof against an honest confirmer (reproduced on 0.41) | checkpoint votes only for this epoch and its neighbours, records pruned by age; no checkpoint from more than one epoch ahead is adopted | `test_far_epochs_cannot_get_an_honest_confirmer_slashed` |
| Checkpoint round on the wrong body | a confirmer usually votes first on another confirmer's ask; its own round built the certificate on a FRESH body, which after a late certificate matched no vote («100000 of 100000 on mine», no checkpoint) | the round builds on the body of its own vote (`Ledger.voted_body`) | `test_round_builds_its_certificate_on_the_body_it_voted_for` |

## Names (0.40, task e220)

Name records (`myname.byte`, `@handle`) use the same confirmers: the slot is `nm:<name>:<prev>` (every record names the one
it follows), one certified record per slot, the certificate hangs on the record (`name_certs` gossip). A claim or renewal
first gets its slot certified without money (reservation), then the fee receipt `namefee:<record id>` is certified; a
confirmer votes for that fee only while it gave the slot to this record (`names.fee_vote_ok`, `node._vote_receipt`). Offline
records are provisional and lose without cost against a certified one. Details, limits and the real-device run of
15.12.2026 (the laptop cut off, PC confirms in 53 ms, the laptop's claim lost without fee): byte `docs/NAMES.md` §2a; tests
`tests/test_names_confirm.py`, `tests/test_names_confirm_nodes.py`.

## Next stage (planned, not built)

1. **Bundling:** one certificate per relay session (running sum, settle per epoch) instead of one per 1-BYTE invoice.
2. **Sharding:** confirmers split by the payer's account prefix; a certificate needs more than 2/3 of the shard's stake, the
 checkpoint joins the shards. Slots are independent, so shards never wait for each other.
3. **Aggregated signatures** (one stamp instead of N votes) for sound and Bluetooth ways.
4. **Confirmer share in the app's Earn** (needs the round close in the node).

## Payments heard before the first stake (0.65, task 27a7)

A receipt that reached the recipient's list by gossip while nobody held a stake stays an offline payment once a committee
exists (only a certificate makes it secure). Before 0.65 the node asked the confirmers only for receipts in the waiting slot,
so such a payment stayed «not confirmed» for good (phone A 16.12.2026: 10,000,000 BYTE from the phone B, paid, the first
stake ). Now `Ledger.unchecked_to_me` lists them and `_ask_certs_for_waiting` asks for them too; the certificate makes
them secure (`tests/test_unchecked_cert.py`).

## Secure stays secure over a restart (0.66, task 27a7)

The saved checkpoint is adopted before the saved receipts come back (`Ledger.__init__`); its pruning of the checked list
(to the receipts present at that moment, none) dropped every checked mark, so after each restart past the first checkpoint
checked payments and the device's own round rewards stood as «offline payments» (phone A 16.12.2026 after the update: 50
rewards, 713 EB, balance 22 MB). The checked list now survives the init and is pruned to the restored list afterwards, and a
round reward is secure by its origin (only this node's own derivation or saved state can hold one: gossip, `accept` and
certificates refuse it). Tests `tests/test_unchecked_cert.py` RestartTest (both fail on 0.65).

## Several stakes side by side (0.68, task b17c)

Before 0.68 one statement per account held ONE amount: after an unlock nothing could be locked for 21 days («it can be
locked again after that»), and the app offered three fixed amounts. Now a statement carries the account's **lots**:
`lots: [{id, amount, t, until}]`, `amount` = the sum of the active lots (= vote and reward weight from the next epoch, as
before), `until` None while a lot is active, else the latest lot date. Lock more at any time (`stake(amount)` adds a lot,
also while another lot is unlocking), unlock ONE lot (`unstake(lot_id)`: its money is free `UNBOND_S` = 21 days after
that statement, the others keep their weight), `collect_stake` drops lots whose date has passed (their money has been
spendable since). Every other ledger checks a new statement against the previous one of the account (`notary.lots_follow`):
a lot never changes its amount or shortens its date, an unlocking lot never becomes active again, a locked lot never
disappears. Old-style statements (no `lots`) are one implicit lot. API `POST /api/stake`: `{amount}` | `{unlock, lot}` |
`{collect}`; `stake_state` adds `lots`, `active`, `unlocking`, `free`, `available`. Tests `tests/test_stake_lots.py` (6)
and the real node in the UX test bed (two lots locked, one unlocked, one more locked while unlocking).

## A stake must stay alive: «stake:live» (0.112, task 4616, owner 24.12.2026 21:51 «Ja»)

**The gap.** `build_committee` weighed every statement whose `until` is None for ever. On 24.12.2026 the everyday phone
held 86.8 % of the stake of the rehearsal network: phone gone (lost, reset, dead) = no payment, name or checkpoint
certified any more, and nobody can unbond for somebody else (`REWARD.md` §24, 1).

**The rule.** In a network whose genesis name carries the tag `stake:live` (`fairnet.LIVE`, `fairnet.stake_live`, the
default of every block made since 0.112; `python -m mesh.fairnet new … --stake forever` makes one without it) a stake
statement weighs in epoch e only while it is **fresh**: `e - epoch_of(s.t) <= LIVE_EPOCHS` (`notary.fresh`, 36 epochs =
6 h). That holds for the committee (`build_committee`) and for the staker share of the round reward (`stake_weights`)
alike: a stale stake confirms nothing and earns nothing until its holder is back. The money stays locked as before
(`locked_amount` is untouched: the 21 days of an unlock and the slashing do not change).

**Renewal.** The holder keeps its statement fresh by itself: every `RENEW_EPOCHS` (12 epochs = 2 h) the node signs the
same lots again with a newer `t` (`Ledger.renew_stake`, `Node._stake_live_tick`), spread like every statement; every
other ledger takes it with the rules it has (`take_stake`: newer `t`, `lots_follow` true, same coverage). Three renewals
fit into one liveness window, so one missed renewal costs nothing. A renewal is made in the first half of an epoch (the
new statement is everywhere before the epoch's checkpoint digest), at once when the statement is about to go stale or
already is (a phone that was off over night renews on its first tick; the History says once «Stake renewed: it did not
count for N h»). Why 36/12: a phone that is off for a night (8 h) has left the committee by the morning, the remaining
stakers certify among themselves; a device that is on renews three times per window; 6 h is longer than any update,
restart or short outage, so a healthy device never flickers in and out.

**Determinism.** Same records, same committee, as before: the rule reads only `t` of the statements everybody holds and
the epoch in question. No new message, no new gossip. `/api/status` `stake.live`: `{on, epochs, renew_epochs, last,
age, weight_paused}` (the app can say «your stake does not count, this device was away more than 6 h; it counts again
from the next epoch on»).

**What does not change.** Networks without the tag (generalprobe 7 `a007144e…` and older) weigh every statement for
ever; the tag sits in the name, so it is part of the network id, and a node of 0.111 refuses a `stake:live` block by its
name check instead of splitting. Tests `tests/test_stake_live.py`.

## Ledger audit dc24 (25.12.2026): what the ledger guarantees since

Fixes in `mesh/balance.py`, tests `tests/test_audit_dc24_ledger.py` (one class per finding). No money rule changed.

- **A round reward enters the list only by this node's own derivation.** `_absorb` drops every rule receipt unless the
  constructor replays the node's own saved list (`own_state`); the context of a TPM payment is filtered the same way.
  Before, a payment of any bound purse could carry forged round rewards to any account in its `context`, and `_record`
  booked them as secure by origin. A mint of a round the adopted checkpoint already settled is a replay for
  `_check_format` too (the bound `record_rule` already had).
- **A slashed stake record is frozen.** `take_stake` refuses a statement of a slashed account that locks less than the
  record held (the one that drops a lot after the 21 days); a hand-signed unlock may still pass, harmlessly (a slashed
  stake counts every lot for ever, `notary.locked_amount`), so the checkpoint bodies of all nodes stay equal. An account
  without a record here still gets its first one (own state, checkpoint body, gossip: it can only add locked money).
- **One vote per slot per epoch, remembered.** `vote_for` records «receipt id @ epoch -> commitment» (`voted`, journal
  op `o`, pruned two epochs after its epoch) and never signs another commitment for that slot in that epoch, also after a
  certificate replaced the version it voted for in the list. Before, an honest confirmer could be driven into a valid
  equivocation proof (vote A, certificate for B arrives, ask for B).
- **A full proof store still blocks.** Above `fraud.PROOFS_MAX` the proof body is dropped (`dropped` in `/api/status`),
  the key is blocked all the same, the proof is handed to the node once, and the block survives a restart (state
  `blocked`, journal op `b`) and a checkpoint (its id names the disputed number).
- **Receipt size bound.** A receipt whose signed text is above `fraud.PROOF_BYTES_MAX // 2` (32 KB) is malformed for the
  ledger, the bound the fraud proof already had: before, two 40 KB versions were a double spend nobody could prove.
- **Replay check under the lock.** `accept`, `take_cert` and `vote_for` ask `_settled` again after taking the lock: a
  checkpoint adopted between the format check and the lock could credit a settled receipt a second time.
- **The checkpoint body carries one stake record per account**, the statement that defines the committee of its epoch
  (`notary.latest_before`); a node that missed one «stake:live» renewal derives the same digest as everybody else.
- **A replaced version takes the stake weight it covered with it.** After `_unrecord` (a certificate for another
  version in `take_cert` / `accept`) the recipient's statement is checked again (`_recheck_stake`) and parked in
  `stake_wait` if no longer covered; before, the weight stayed until the next checkpoint.
- **A parked or funded staker is slashed even without a current record** (`take_slash`); only a key nobody ever funded
  or staked here is noise.

## Security audit of 26.12.2026 (task 6373): what changed here, what waits

Fixed in branch `sicherheit-6373` ([`docs/SECURITY-AUDIT-6373.md`](SECURITY-AUDIT-6373.md)):

- **Two certificates of one slot slash the double signers (C2).** `Ledger.take_cert` dropped a second certificate for a
  receipt id silently («gossip brings each certificate from every neighbour: no second check»); a confirmer with more than
  two thirds that certified two versions of one payment, the certificates travelling apart, kept its stake, because the
  equivocation proof was built only inside a node's own vote collection. Now `_cert_equivocations` compares the votes of
  the held and the arriving certificate and slashes every confirmer that signed both (`notary.equivocation`); the node
  spreads the proofs (`Node._spread_new_slashes`). `tests/test_security_6373.py` CertificateEquivocation.
- **A stake statement dated ahead is refused (C7).** `take_stake` takes nothing more than one epoch ahead of this clock:
  seven statements dated ahead had kept a dead device «fresh» under «stake:live» for 42 hours.

The owner approved every recommendation of the audit file on 26.12.2026; the ledger side is built in task 3812 (below),
the node side too: the first checkpoint on trust comes from an own device only (C3, `node._first_checkpoint_trusted`);
an uncovered stake statement is forwarded only for an account that holds money or a chip place here, and one link's
statements are bounded per window (C6, `node._stake_msg`). Nothing of §2 is open on the ledger.

## Security audit 6373, the owner's decisions on the ledger (task 3812, 26.12.2026)

Branch `3812-ledger`; tests `tests/test_security_3812_ledger.py` (18, sixteen of them red on the code before). Nothing of
this changes what a checkpoint body or a committee is made of; where a rule reads the local clock or the local list, it
is an ACCEPTANCE rule of that node only (delay, never a false «secure»), as noted per point.

- **C1/C8 Certificates count for two hours, and a certified slot is never re-certified.** `Ledger._cert_for` takes a
  certificate from the network only for an epoch at least `max(adopted checkpoint epoch, now − notary.CERT_FRESH_EPOCHS)`,
  `CERT_FRESH_EPOCHS` = 12 epochs = 2 h at the 10-minute epoch (`EPOCH_S` = 600). Before, `CERT_EPOCHS_BACK` (3024 epochs
  = the 21 unbonding days): whoever held more than two thirds of the stake in ANY epoch of three weeks (the first staker
  of a network, the one phone awake one night under «stake:live») could certify any receipt today with that old epoch,
  and `accept` even replaced a version already certified here with such a certificate; the security of every payment was
  that of the weakest committee of three weeks. Why 12: one renewal interval of «stake:live» (`RENEW_EPOCHS`), so every
  statement behind the admissible committees was re-signed by a device alive within the current renewal period; an honest
  certificate is collected at payment time and travels within seconds (payment onion, gossip). The 21 days still hold for
  the node's OWN saved certificates (`take_cert(cert, own_state=True)` in the constructor: it checked them when they were
  fresh). A slot that holds a certificate here is never replaced by another certified version (`accept`, as `take_cert`
  since 6373): the second certificate yields equivocation proofs against every confirmer that signed both
  (`_cert_equivocations`, `node._spread_new_slashes`) and a fraud proof against the payer, the first version stands.
  Honest effect: a payment that arrives with an older certificate waits in the slot («offline payment»), the node asks
  the current committee (`_ask_certs_for_waiting` covers `waiting` and `unchecked_to_me`; `take_cert` leaves the id out of
  `certs`, so both lists still name it). The own-vote memory `voted` (2 epochs) needs no change: an honest confirmer votes
  only in the current epoch; a stranger's double vote for an older epoch within the window is caught when its two
  certificates meet. Determinism: a certificate's validity depends on the clock of the node, but that was so before (the
  21-day floor); the checkpoint body settles only receipts whose certificate a node HOLDS, as before, and a node that
  refused an old certificate aligns with the next checkpoint it adopts.
- **C4 The unbonding clock is the first sight, not the holder's date.** An unlocking lot is locked at a node until
  `notary.free_at(lot, seen)` = max(lot's own `until`, first sight here + `UNBOND_S`); the first sight per lot is kept in
  `Ledger.unlock_seen` (`{account: {lot id: [when, amount]}}`, state field `unlock_seen`, journal op `n`). The holder's own
  node saw its statement when it signed it (`_stake_statement`), so an honest unlock takes exactly 21 days there; a
  statement from a checkpoint body dates from that checkpoint's epoch (`adopt_checkpoint` → `take_stake(seen_t=…)`: the
  network vouched for it by then); a saved state without the field (an upgrade) keeps the lot's own date. A lot the
  holder drops from its statement («collect») before the local date still counts (`notary.locked_amount` reads
  `unlock_seen` for lots the statement no longer carries), so collecting frees nothing early; the entry goes with the next
  statement once free and dropped. Before: an unlock dated 20 days back freed a double voter's stake in a day, long before
  a proof of its double vote could travel. Determinism: `locked` enters `available`, `_covered` (votes) and the display
  only, never the body or the committee (a statement with a date weighs 0 whatever the clock says); `check_stake` and
  `lots_follow` are untouched, so every node still admits the same statements.
- **C5 Stakes are covered by certified money only.** `take_stake` and `_recheck_stake` test the lots against
  `Ledger._stake_cover` = `final_in` (base, genesis, own receipts, round rewards this node derived, chip receipts with
  their history, payments to me with a certificate) + `cert_in` (certified receipts to other accounts, kept in step by
  `_record`, `_keep_cert`, `_make_final`, `_unrecord`, rebuilt by `adopt_checkpoint`) − spent. A receipt heard by gossip
  covers nothing: a 1-BYTE double spend to two own accounts no longer splits the committee between the nodes that heard
  either version (test `two_versions_to_two_own_accounts_give_one_committee_not_two`). A statement whose certificate has
  not arrived is parked (`stake_wait`) and comes in with the certificate (`retry_stakes`). When a fraud proof blocks a
  payer, the stakes of everybody it paid are checked again (`_add_proof` → `_recheck_stake`); with certified cover this
  changes nothing (the confirmers settled that version), it is the hook the audit asked for. Round rewards are derived
  locally and secure by origin, so a stake from own rewards covers everywhere (the main network's only money).
  Determinism: admission now follows the certificates, which are the same artefacts the checkpoint body settles, instead
  of the order gossip arrived in.
- **C6 Free keys cannot evict waiting statements.** `stake_wait` is bounded by `STAKE_WAIT_MAX` (4096, as before); when
  full, `_park_stake` drops a parked statement of an account that holds nothing here first, then the oldest, and a
  newcomer that holds nothing here while every parked statement is funded is not parked at all. `Ledger.
  stake_worth_forwarding(account)` tells the node whether a PARKED statement is worth a forward: the account holds money
  here, has a record, or holds a chip place the node remembers (`places_hook`). Node side (not in this branch): forward
  parked statements only when `stake_worth_forwarding` says so and bound the number of parked forwards per link and
  message (`node._stake_msg`).
- **A3 The checkpoint body is never cut.** `checkpoint_body` carries every account; above `CP_BODY_BYTES_MAX` (3 MB of
  the 4 MB frame, votes and header in the rest) it returns None and notes the reason in `cp_refused` (`/api/status`
  `stake.cp_refused`), `vote_checkpoint` then casts no vote. `CP_ACCOUNTS_MAX` is gone; `CP_ACCOUNTS_WARN` (20,000) is a
  status threshold only. The same test runs on every node (the body is the same), so nobody votes for a cut state and no
  node differs on it. Follow-up: page the body (see «Honest limits»).

## Island healing: a minority view resyncs its ledger (0.164, task 4357, 31.12.2026)

What stood on 31.12.2026 from round 344 on: two chip places (the phone C, cut off on 29.12. and certified alone since, with a
lone checkpoint; the tethering phone, on a build of 25.12. until 13:23) held ledgers without the money of the others. Their
round bodies named one staker (themselves), the PC's and phone A's named three; every place refused every other body over
«stakes» (`rounds.incompatible`), and with four places the two of one view were never two thirds. Nothing healed by itself: a
node never replaces a round under its own checkpoint, and it never passes the majority's checkpoint with the committee it
derives from its own list.

Since 0.164 every place notes WHOSE bodies carried WHICH stake view (`Rounds.note_view`, one voice per chip place, from the
proposer's own prevote `pv`). A place whose own view (what its ledger derives now) is held by fewer places than another view
in each of the last `VIEW_ROUNDS` (3) open rounds, that other view by at least two places, is the minority
(`Rounds.minority_view`): it starts its ledger over (`Node.resync`): `ledger.json`, its journals and `rounds_certs.jsonl`
go aside as `*.island-<stamp>` (never deleted), a fresh ledger of the same network keeps the own vault counter (a number is
never signed twice) and the own stake statements (parked until their money is back), the beacon memory, the open rounds,
my votes and the pending certificates stay. Then every neighbour gets `ledger_ask` (it answers with everything a fresh link
gets: stakes, attestations, TPM bindings, slashes, its checkpoint, the beacon and certificates of the last rounds, all
ledger and certificate pages; once in 10 minutes per link) and `checkpoint_ask` from round -1 (the certified history in
pages of 256, the next page asked at once). The rounds are minted here from the certificates of the places' majority, the
others' stakes are covered, this place prevotes their bodies again. A checkpoint of an own device is taken on trust as for a
fresh node, any other after the committee check (above). At most once in four hours (`resync.json`), never in the first ten
minutes of a run, never against a single other place, never on a tie (two islands of one place each stay as they are: the
owner can `POST /api/resync` on the one he judges wrong; `GET /api/resync` shows the last resync and the view count now).
`resync_auto: false` in the node config switches the automatic resync off. No rule of the network changes: a resync is one
node's own list, the certified bodies stay what they were.

Waiting payments («Payment received offline – not confirmed»): the recipient asks a LINKED payer for its purse history
(`history_ask`, once in five minutes per payer); the payer answers with its receipts since the binding and the receipts that
paid it, in ledger pages, and the recipient's list check takes the payment out of the waiting slot. Before, only the payment
itself carried the history once (`_pay_send`), so a recipient that had missed an older receipt of the payer waited for ever
while the payer was linked. A payer out of reach (the Notebook since 30.12.2026 18:41) waits as before until it is back.
### The second trigger: the places' word (0.174, release watch run 20, 31.12.2026)

What stood on 31.12.2026 from round 361 on: five chip places (the PC, phone A, the moto, the phone B on LTE only, the phone C on a
build of 30.12.) and three to four stake views at once. The phone B's list covered a stake of 163 EB of its own that every other
list holds 0.8-1.6 EB for; the phone C's list its own island money; phone A had just signed a statement above what the others
hold for it (parked on the PC and the entry point, `/api/stake` `parked_foreign`). No view was held by more places than any
other, so `minority_view` said nothing anywhere, and with five places a body needs four votes that no view had: nothing
certified for over an hour, nothing healed.

What every island DOES see, without any majority: the chip places it links to answer its newest stake statement with
«parked» (`stake_ack`: my money is not in their list) while its own list covers it, and the rounds stand still. Since 0.174
`Node.island_by_acks` is the second trigger of the same resync: my newest statement is in my own list, at least
`VIEW_MIN_PLACES` (2) linked chip places (a place = `place_of` of the link's account) have said «parked» for a whole round
(the FIRST «parked» of a link is kept, a fresh one from gossip lag counts nothing yet), and nobody certified a round for
`ISLAND_ACK_STUCK` (3) rounds. One place is enough when the asymmetry is proven (0.175, the same day: the LTE phone and
phone A each linked to ONE chip place, the PC, so two acks never came): that place's own newest stake statement is taken in
my list (its money is all here) while it parks mine (my money is not all there), so my list is the superset and the extra
money is mine alone. Two islands park each other and neither holds the other's statement: nobody moves. A node that merely
lags (pages missing) parks the others and is counted by them: it never has a parking place and never resyncs this way.
Then `Node.resync` as above, with the same limits (once in four hours, never in the first ten
minutes, `resync_auto: false` switches both triggers off). A node whose own statement waits in its own `stake_wait` (after a
resync, until the pages bring its money back) is no island by this rule. `GET /api/resync` shows it as `island`
({places, stuck, statement} or null). Still no rule of the network changes.

**The vote memory comes along (0.176, the same evening).** At 18:42 the PC itself resynced by the view count (two places held
another view), the LTE phone too; both voted again for the other version of slots they had voted for before, and the network
slashed both within a minute (18:43:10 «Confirmer e6232d16 voted for two versions of one payment: stake slashed», 18:43:16 the
phone): `voted` and `cp_voted` of ledger.json had gone aside with the list. Since 0.176 `Node.resync` carries both into the
fresh list, like the vault counter: one vote per slot per epoch is the device's promise, not its list's. A slash already
recorded in the other lists is not undone by a build; that is the owner's call (`docs/RELEASE-0.x.md`, run 20).


## The body names its committee: «committee:body» (0.180, task 0d72, release watch run 21, 31.12.2026)

Until 0.179 the confirmers of a round were «the places of the body's closing list and of every account THIS node saw revealing in
rounds s-1..s+1»: a certificate with three votes was final at a node that knew four places and pending for ever at one that knew five
(the stall from round 361 on, 31.12.2026, docs/REWARD.md §40). In a network with the tag the body names every chip place of its
committee (`places`), the certificate is checked against that set only (`rounds.round_committee(s, body)`), and what stays local is
the vote (a place refuses a body that leaves out a place it saw or names one it cannot check, `Rounds.places_mismatch`) and a delay
(`DOUBT_ROUNDS` for a certificate whose body leaves out a place this node saw; a certificate naming a place without a checkable record
waits for the record). Two certificates of one round: more signing places, then the body naming more places, then the smaller digest;
a fuller copy of the same body replaces the copy held. `tests/test_committee_body.py` (8).
