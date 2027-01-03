# Main network (since 0.64)

decision of 15.12.2026 (task 06ed): «We are moving from the test network to the real mainnet. Away from the name test network, towards
mainnet, so that we have no problems later.»

| What | How | Where |
|---|---|---|
| Default network | every node is on the **main network** unless its config says `"network": "testnet"` (or `BYTE_NETWORK=testnet`): the old test network 3 is a developer option only | `mesh/network.py` `kind`, `bundled` |
| Main genesis | a fair block (`mesh/fairnet.py`) that allocates **nothing** (since 0.67, task 85c1): circulation 0, the cap `max_supply` named in the block in ITS units and rule (since 0.133: **no cap, `max_supply` is `null`**, with «units:8 | supply:halving:32EB/20000/1YB/1EB/1000s»: 1 YB exactly after 45,000 rounds, then 1 EB a round for ever, `docs/REWARD.md` §37; 0.125–0.131: 1.585 ZB = 2^16 × (2^81 − 1) units with «supply:2^80/2^16», §29; 0.122–0.124: 6.338 ZB with «supply:2^82/2^16»; 21 YB = 2.1 × 10^27 units before); every BYTE is minted later by the round reward; nothing to anyone, no special account, no premine, no pot (0.64/0.65 had the 21 YB on the rule account; such blocks are refused now); every device starts at 0 | `mesh/mainnet_genesis.json`, `network.load_main` refuses a developer block |
| Network id | sha of name (date + headline) and the one-time issuer key; the link key is bound to it (`network.link_key`): nodes of two networks never finish a handshake | `mesh/network.py` |
| Separation | `data_dir/network.json` names the network of the files; files of another network (or of a node before 0.64) move to `data_dir/networks/<name>-<time>/` before the ledger opens: ledger + journals, names, payment history, counters, rounds, explorer cache. Keys, contacts, chats, pages, settings stay. Nothing is deleted | `network.separate`, `tests/test_mainnet_start.py` `Separation` |
| TPM purse | a binding names its network (`tpmchip.load_bindings`): none carries over; a main-network binding is made again with `tools/tpm_helper/bind_purse.py` (it reads the node's network). Since task 96c3 the binding is stamped by the TPM and travels by gossip (`tpm_bind`, kept in `data_dir/tpm_bindings.json`, moved aside with the network): it no longer waits for a build | `docs/TPM-PURSE.md` «What travels by gossip», `tests/test_tpm_gossip.py` |
| Round reward | runs in the node from round 0 (`mesh/rounds.py`, `docs/REWARD.md` §10); one place per device (§11) | `/api/status` `network`, `rounds` |
| Developer block | `python -m mesh.fairnet new "HEADLINE" --out FILE --start now --dev --round-s 20`: main rules with lab rounds; put it as `data_dir/genesis.json` (or `POST /api/genesis`); never bundled | `tools/start_rehearsal.py` |

## The block bundled today: dress rehearsal 8 (0.133, 26.12.2026)

`mesh/mainnet_genesis.json` since 0.133 is the **dress rehearsal 8** block «BYTE | 2026-12-26T22:45:00Z | Dress rehearsal 8 of the
main network: fine halving 32/16/8 EB to 1 YB then 1 EB for ever, relays paid by receipted traffic, fees by work (0.133) | payout:whole |
lot:place | seed:chip | stake:live | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node | pay:traffic | fees:work»
(network `f8d4352d…`, start 26.12.2026 22:45 UTC, no allocation, task 0df5). It is the first block with all nine rules of the real start
(§17, §18, §21, §25, units §28, supply §37, `commit:node` §33, `pay:traffic` §32, `fees:work` §36); the block of 3 January differs only in
its start moment and its headline. Every device was reset to zero for it: History, ledger, rounds, receipts, Explorer cache and the
archive of older networks were deleted (keys, chip bindings and wallet words stay). Since 0.133 `events.jsonl` and `earn_days.json` are
network-bound files too, so a node that switches the network no longer keeps the History of the old one. Builds link with the public
link key `PUBLIC_JOIN_KEY` (`mesh/network.py`) unless the node config sets its own `join_key`.

## Dress rehearsal 7 (0.100, 22.12.2026)

`mesh/mainnet_genesis.json` since 0.100 is the **Generalprobe 7** block «BYTE | 2026-12-22T19:00:00Z | Generalprobe 7 des
Hauptnetzes: Relays zufaellig aus dem ganzen Netz, ganze Seiten, Runden mit zwei Dritteln der Chip-Plaetze (0.100) |
payout:whole | lot:place» (network `a007144e…`, start 22.12.2026 19:00 UTC, no allocation, task 1999). It carries
`payout:whole` (§17) and `lot:place` (§18) but **not** `seed:chip` (§21, 0.108) and not `stake:live` (§25, 0.112): those
rules are bound to the name and run only in the block cut on 3 January. It is a real main-network block with the real rules; it is not the start. The blocks
before it (dress rehearsal 6 `73403ab1…` of 0.82, rehearsal 5 `48d99770…` of 0.75, the Generalprobe of 0.67 `50e33580…`,
0.64/0.65 `5f43c7ac…` with the 21 YB on the rule account) are history: a node moves their files to `networks/` by itself.

## BYTE like Bitcoin (0.67)

| What | How | Where |
|---|---|---|
| Circulation | starts at 0; `Ledger.total_supply` = genesis allocation (0) + what the rule account paid out − what was paid into it (fees and wage tickets until their payout round); `/api/status` `total_supply(_text)`, Explorer «In circulation» | `mesh/balance.py` |
| Cap | `reward.TOTAL` (the rule of the network: **`None` = no upper bound** with «supply:halving:32EB/20000/1YB/1EB/1000s» (1 YB after 17.1 months, then 1 EB a round; the ledger then bounds the rule account by `reward.cap_at(round)` = what the schedule has minted by the end of the highest round minted so far, since 0.183 (before: the receipt's own round, which refused a late certificate once later rounds were minted, `tests/test_late_cert_cap.py`)), 1.585 ZB with «supply:2^80/2^16», 6.338 ZB with «supply:2^82/2^16», 21 YB before), `Ledger.max_supply`, Explorer «Max supply»; every mint receipt fits inside the reward of its round and the rule account never pays out more than the cap of its rule (1.585 ZB since 0.125, 21 YB in old networks) + what came in (`Ledger._rule_covers`) | `mesh/balance.py`, `tests/test_reward.py` |
| Schedule | a rule of the network (`docs/REWARD.md` §37, tasks 2b49 + 8990): with «supply:halving:32EB/20000/1YB/1EB/1000s» (every block since 0.133) rounds of 1000 s, an era of 2×10^7 s = 20,000 rounds, the reward of a round is 32 EB, 16 EB, 8 EB until exactly 1 YB is minted (after 45,000 rounds = 17.1 months: 0.82 YB after one year, 1.02 after two), then 1 EB a round for ever (31.5 ZB a year, about 3 % of the circulation a year, falling slowly), never 0, no upper bound, no last minting round; with «supply:2^80/2^16» (§29, task 0a10; every block of 0.125–0.131) 2^80 units a round (12.09 PB at eight decimals), halved every 2^16 = 65,536 rounds (455 days), total 2^16 × (2^81 − 1) = 2^97 − 2^16 units = 1.585 ZB, every halving exact, main payout about 10 years: 40 % after one year, 89 % after four, 99.6 % after ten, then a very long tail of minimal remainders, last minting round 5,308,415 (about 101 years); with «supply:2^82/2^16» (0.122–0.124, §26) 2^82 units a round, 6.338 ZB, last minting round 5,439,487; without a tag 50 EB per round, halved every 210,000 rounds (73 eras), one unit a round after the halvings until exactly 21 YB (last minting round 20,579,999) | `reward.schedule`, `reward.reward`, `reward.emitted`, `reward.LAST_ROUND` |
| Fees | NOT burned: a fee to the rule account (own name, change of name, network fees) is paid out again by the first round that opens after the epoch of its certificate, on top of that round's reward and split like it (20 % stakers / 80 % relays with a verified chip; `reward.pots(r, fees)`, `names.pot_fees`, chip field `fees`); the mint cap is untouched (fees are redistribution); a fee WITH a receiver (friend request) is paid to that receiver; a receipt naming more `fees` than its round's body is refused by the per-round bound (reward + named fees) | `reward.check_receipt`, `tests/test_names_free.py` |
| Why not burning any more | decision of 16.12.2026: like Bitcoin (block reward + fees). The price: nodes must hold the same fee certificates before they settle the payout round; the payout round is the first one after the END of the certificate's epoch, so a certificate has the rest of its epoch plus two rounds to reach everybody (85c1 had chosen burning to avoid exactly this input) | `docs/REWARD.md` §0 |

## Dress rehearsal 2, «as if it were the real start» (16 December 2026 afternoon, task 0e32)

- **Lab** (`tools/start_rehearsal.py`, now six fresh nodes incl. a laptop gateway behind the phone B, 20-s rounds, 21 steps):
 fresh keys, circulation 0, rounds mint, contact request with fee, chat, payment over a relay, internet over BYTE through
 exactly three relays to the gateway (lab web server), update over BYTE from the PC as release holder (nothing installs
 without a tap), stake in several lots and the committee, the round reward really split 20 % stakers / 80 % relays,
 certified online payment, offline payment (payer and recipient without confirmers) confirmed once online, one lot
 unlocked alone with the 21 days checked in time lapse under the ledger lock, relay reward only for devices with a
 verified chip, agreement of all nodes,
 circulation = out − in of the rule account and never above the schedule, explorer numbers (whole counts, text twins,
 the rule account no longer a row) and answers below 300 ms.
- **Faults found and fixed by the lab**: (1) the explorer listed the rule account as an account with «−940 EB»
 (`mesh/explorer.py`); (2) a free exit is direct-only by default (`node.direct_only`), so a lab gateway must be priced
 or `direct_only: false`; (3) a relay advances the price of the next hops for the WHOLE possible reply (8 MB page ×
 hops) from its own balance (`node._relay`: «own balance does not cover the relaying»): a relay with little BYTE cannot
 relay a full-page request even when the requester is rich (since 0.134 its error names the relay and both numbers, task 383a); (4) a payment whose payer reaches the confirmers arrives
 WITH a certificate and is secure at once even at an offline recipient (by design): an «offline payment» needs both
 sides without confirmers; (5) a checkpoint compacts old receipts into base balances, so the list alone is not the
 whole history of the circulation.
- **Series**: debugging runs 01-09 (findings above), then the serial series `lauf-0e32-NN.json` in
 ` (internal test notes)until three green in a row without a hand (`serie-0e32.txt`).

## Dress rehearsal (16 December 2026)

- **Lab** (`tools/start_rehearsal.py`, five fresh nodes, 20-s rounds, 13 steps): runs 1-5 found and fixed five faults
 (chained round seed split a node off, uncovered wage tickets, request fees not spread, dropped beacon forwards, a check
 of the script), runs 6, 7 and 8 green in a row without a hand.
- **Devices** (0.64 on PC, phone A, phone B, phone D; the laptop offline; phone E waits for a tap): every node moved its
 test-network files to `networks/before-0.64-<time>/` by itself; the phone A on 0.63 saw 0.64 over BYTE first; rounds 0,
 1 and 2 were settled with the same rule receipts on PC, phone A and phone B (same balances of every account on all three);
 friend request with fee, chat, payment over the PC as relay (1.01 BYTE earned), stake, confirmers active from the next
 epoch, a certified online payment and the name `@generalprobe` with its fee to the relay pot.

## The real start (3 January 2027, 18:15:05 UTC)

Nothing of this goes online without the maintainer's explicit yes, the audit and the legal review (byte docs/GENESIS-DISTRIBUTION.md).

1. On the day, **in the morning** (the block must be on every device before 18:15:05 UTC: round 0 starts at
 `reward.START` whatever the cut time, rounds nobody saw are never minted, like Bitcoin blocks without miners):
 `python -m mesh.fairnet new "<headline of the day>" --out mesh/mainnet_genesis.json`, then
 `python -m mesh.fairnet check mesh/mainnet_genesis.json`. Since 0.111 the command line cuts the main-network rules by
 itself (four since 0.112): the name must end in `| payout:whole | lot:place | seed:chip | stake:live` (whole payout §17 —
 maintainer's yes of 24.12.2026, task 9076; place lot §18; chip seed §21; live stake §25 — maintainer's yes of 24.12.2026
 21:51, task 4616). `new` prints the name and warns when a tag is missing; `--payout fold`, `--lot none`, `--seed all`,
 `--stake forever` are only for lab blocks with the old rules. No `|` in the headline.
2. Version + build as usual (one commit, all devices). Every node that starts the new build moves the rehearsal data to
 `data_dir/networks/` by itself and starts at 0 on the new network id.
3. TPM purse of the PC (since task 96c3, branch `tpm-gossip-96c3`; before it the order had to be «cut the block,
 bind_purse, THEN build», because the binding travelled only inside the build): after the build, stop the app and every
 node on the PC (`bind_purse.py` refuses otherwise), `python tools/tpm_helper/bind_purse.py --data <PC node data dir>`,
 start the app again. The TPM stamps the binding, the PC's node holds it from its own store and hands it to every link;
 the other devices check it themselves and pass it on, and the PC has its place `T:<AK name>` everywhere: no copying,
 no second build. The AK stays the one enrolled in `mesh/roots/tpm_aks.json` (it does not change with a new network).
 A second Windows device with a TPM gets its AK enrolled on the device itself: `python tools/tpm_helper/enrol_ak.py --tpm "<maker, device>"`
 (credential activation against the maker's EK certificate, as administrator), its record goes into `mesh/roots/tpm_aks.json`
 with the next build (the Notebook, 26.12.2026, task 4ce2: 0.129 carries the PC's Intel PTT and the Notebook's Nuvoton AK), then
 `bind_purse.py` on that device like on the PC.
4. Devices up and linked before the start moment: round 0 pays the first reward to the relays on its closing list.

## Block of 0.129: Vor-Start-Netz 9 (task 4ce2, 26.12.2026)

The pre-start network was cut again from zero as a start rehearsal with the corrections of 26.12.2026: network
`2ab016bff97623c5…`, start 2026-12-26T16:00:00Z (17:00 local), all six main-network tags. New in the build: the Notebook's
Nuvoton TPM is an enrolled attestation key next to the PC's Intel PTT (`mesh/roots/tpm_aks.json`, `tests/test_tpm_aks.py`),
so the network starts with three chip places (PC TPM, Notebook TPM, phone A TEE); the laptop, the VPS, the rooted phone and
the custom-ROM phone relay without a place (`docs/NETWORK.md` §6). The reward rule did not change: with `lot:place` every
place on the closing list earns the same share each round (`docs/PLACE-LOT.md`). Why the wallets of 0.128 looked empty on
26.12.: the devices without a chip had 0 by the rule, phone A had 0 until it joined the new network at 13:13 and got its first
half round at 13:43; the PC held the full rounds 0-65 alone (828 PB) because it was the only place online. The headless
render check of the app's wallet against the live node (`assistant tools/byte_ui_probe.py`) shows the node's exact balance.

## Since 0.74: the four critical gaps of the internal audit closed (`docs/REWARD.md` §12)

| What | How |
|---|---|
| Round certificate | with confirmers, a round is minted only from the inputs their certificate fixes (seed, closing list, places, wage tickets, stakes, fees; > 2/3 of the stake); a node whose own view differed mints the certified body; no certificate = nothing minted anywhere; since task da90 the voters are the round's **chip places** (one chip = one vote, from round 0, no timing rule any more, `docs/REWARD.md` §13), the stakers only for a round without any place; certificates carry their reveals and attestations and every node passes them on; each voter has a drawn proposer time (since task da90 from its account alone, spread over one round) and asks when it has come, the other confirmers verify its body and vote for it, so differing views converge |
| Wage tickets in time | a ticket counts for round r only if the node held it in its list during round r (`rounds.json` `heard`): nobody can wait for seed_{r+1} and then pay a ticket drawn onto his own places |
| Beacon commitments in time | a commitment for round r moves the seed only on a node that got it while round r−1 ran (`rounds.json` `cheard`, task 96c3): nobody can see the reveals, try nonces offline and feed the matching commitment as history; a confirmer never votes for a body over a commitment it did not hear in time (`docs/REWARD.md` §14) |
| Start share | to the chip places of the closing list only; a 0-stake statement alone is no part |
| One phone = one place | the place is the chip's attestation certificate (every key of one chip = one place), the chip key signs the beacon of every round (`/api/place/sign`, the app's PlaceSigner), Google's revocation snapshot (`mesh/roots/android_attestation_status.json`) refuses leaked key boxes; no app signing key decides; on phones with remote key provisioning (Android 13+, one attestation key per app) only a key made for the app named `org.bytenet.app` holds a place (one per user profile) |
| Checkpoints | take rule receipts by round; a round inside the checkpoint can never be minted again |
| Proposer bodies (task 4de8, `docs/REWARD.md` §16) | a place never signs a body that leaves out its own chip-signed reveal, a body ticket must be in time at the confirmer too, the proposer time is drawn per place (not per account), a phone's root of trust counts only from the chip's hardware-enforced list |

## Honest limits

- Since task da90 (after generalprobe 4 split the ledger) every round is certified by its chip places, one chip = one
  vote, from round 0 on, with or without stake; nothing is minted from an own view (`docs/REWARD.md` §13). A round
  needs at least two thirds of its chip places (ceil(2n/3), `rounds.PlaceCommittee`, §19: with three chips two must sign,
  with two chips both), a round that stays open is minted later only until the next stake checkpoint (§22: past it the
  round is lost for good). Voters that disagree on a round leave it unminted.
- A device that joins late (also a stranger: nobody's own device, nobody's contact) asks its neighbours for every round
  certificate from round 0 and mints the whole history itself before it can check a checkpoint (`docs/NOTARY.md`
  «A stranger needs no trust», task 909d; up to 0.104 it got only the rounds after the neighbour's checkpoint and its
  ledger stayed empty for good, the Notebook on 22.12.2026). It takes as many rounds of messages as the network has
  certified rounds (one certificate each, 256 per ask); a neighbour hands over only what it archived itself.
- The join key of `.secret.json` still closes the network to devices without it; a public start drops it (open).
- Phones: a leaked, not yet revoked attestation key box is one extra place per key box (the revocation snapshot is as
  fresh as the build); older phones with a batch attestation key share one place per batch; modern phones with remote
  key provisioning hold one place per user profile of the app (`docs/REWARD.md` §12, honest limits).
- Confirmers: a confirmer that voted for a proposer whose body fell short of 2/3 keeps its vote (never two digests), so
  a round can still stay open when the first proposer's view verifies for some but not for more than 2/3 of the stake.
- Beacon: a confirmer that was away while the commitments of a round went out cannot verify that round's bodies and
  mints it from the certificate; the withholding bias stays one bit per withheld reveal (`docs/REWARD.md` §14).
- Clock: a device whose clock is more than a few minutes off misses its commits and reveals; since task 909d the node
  measures the offset against its neighbours (`/api/status` `clock`) and the app says «Check this device's clock», no
  rule corrects it (`docs/REWARD.md` §14). A dead fixed address is dialed with a backoff up to 10 min instead of every
  3.5 s (`docs/INTERNET-P2P.md`), a reply over a closed link no longer kills its thread (`tests/test_link_robust.py`).
- The data of a wage ticket do not ride over the drawn relays yet (`docs/REWARD.md` §9); since 0.89 the node's own ticket is
  off by default and taking part in the control channel is the lot (`docs/REWARD.md` §18).
- Proposer (task 4de8): it may still leave out wage tickets, also selectively after the seed, and the reveals of fewer
  than 1/3 of the places (open concept question, `docs/REWARD.md` §16).
