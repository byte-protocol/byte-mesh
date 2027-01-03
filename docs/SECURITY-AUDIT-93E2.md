# Decentralisation audit 93e2 (27.12.2026, task 20261227-094646-93e2)

Question (owner, 27.12. 09:44): where does the network run CENTRALLY, so that one actor can exploit it, and close it.
Method: three independent read-only reviewers (time/randomness/leader/prices; bootstrap/update/roots/gateway/API;
checkpoint/round body/names/settlement), every finding checked against the code; branch `dezentral-93e2` (not merged,
not built, not distributed: the restart task 383a runs, and a net-rule change needs a new block anyway).

## Built (branch `dezentral-93e2`, tests/test_decentral_93e2.py, red before / green after)

| # | Central point | Fix |
|---|---|---|
| Z1 | The proposer's body names the relaying traffic of every place; voters only checked «not more than I hold». One place that proposes first in lap 0 named only its own traffic (or none) and took the whole relay pot (REWARD §32b said «a third of the places»; one is enough). 3812 B1 made tickets and reveals symmetric but not `traffic`. | Lap 0: a body must name every relaying receipt the voter heard in time («a relaying receipt heard in time here is left out»); relaying receipts get a heard note. Lap ≥ 1 one-way as before (gp7). |
| Z2 | The creditor of a relay invoice chose the round of the receipt (any round), so paid traffic could be placed in a round where only one place had traffic. | The debtor pays only a reference whose round is within `INVOICE_ROUND_SLACK` = 2 rounds of now. |
| Z3 | A name reservation cost nothing: a key with one fee of balance held any number of names for 30 min each (and again with a new commit), also to block a victim's name for good. | A confirmer counts the unpaid reservations it already voted for per key (`Names._reserved`): the balance must cover all of them. No cap, no special account: capital in proportion to what is held. |
| Z4 | Internet exit needs neither chip nor pledge and was drawn by price: a swarm of cheap free keys saw every URL. | `Node.routes_for` draws exits with a chip place first (`_exit_placed`); keys without one only while no placed exit is reachable; a gateway picked by hand stays. test_gateway_fallback test_5 |
| Z5 | Lenient laps (≥ `SYMMETRIC_LAPS`) let a proposer leave any ticket out. | A ticket held here since an EARLIER round than s (`heard < s`) is refused when left out in every lap («a ticket held here since an earlier round is left out»); only what was heard in round s itself stays one-way (gp7). Gossip reaches every place within a round, so a split payer cannot make this stall. Reveals and relaying receipts stay as before. |

## Found, NOT closed here (needs the owner's decision, a key, or a protocol step of its own)

| Sev. | Central point | Proposed decentralised solution |
|---|---|---|
| high | Chip places of PCs come from `mesh/roots/tpm_aks.json` (2 entries, both the owner's): whoever signs the release decides who gets a place; Android places hang on Google's roots + a revocation snapshot of the build | Credential activation by drawn existing places (E2b), counted from ≥ 1/3 distinct activators in the certified body; revocation list in the checkpoint |
| high | One publisher key for updates, start list and Android signing; stolen key = a release everybody follows; `take_retire` of a stolen key is irreversible | ≥ 2 independent rebuilders in `start_follow.json` before the public start; Android lineage key pre-made; retire needs two signatures or a waiting time |
| high | `pay:traffic`: payer without place (or a second own chip) pays the own relay in a cycle at no cost; the weight is the traffic | The weight only from payments along a route drawn beforehand (route lot, REWARD §32b next step); net flow per pair; not built: needs a design decision on what a relay's weight is |
| mid (hardened, not closed) | Lenient laps: a proposer may leave tickets/reveals/traffic out once the symmetric laps are over. Since 93e2 `SYMMETRIC_LAPS` = 3 (was 1): the attacker needs three failed laps in a row (three rounds, each failure costs a ticket) and the first slot of lap 3. Why not strict for ever: a payer that gives a ticket in time to a third of the places and late to the rest would stall the round for good (gp7); that is the reason for lenient laps at all | Real closure needs «heard» attestations: a late-heard item counts as timely when the body carries prevotes of ≥ ceil(n/3) places for a body with it (one of them honest). Not built: it changes the ask message and needs a design review |
| mid | Fork choice (`_rank`: more places, then smaller digest) is grindable by a faulty place that signs two bodies | Tie break with a later certified seed; double signers leave the committee on proof |
| mid | Time is the local system clock (a LAN with false NTP drops a place from every closing list) | Round time = median of the signed beacon times, last certified round as floor |
| mid | Route choice of a sender is not verifiable (own random key) | Key = id of the first receipt, relay checks the drawn chain against the topology |
| mid | Checkpoint body takes the proposer's gossip view (uncertified receipts, stakes, slashes); one try per epoch | Only what lies N epochs back and is certified; re-vote on the digest with most votes |
| mid | No discovery among strangers: in practice everything goes through the VPS entry point (decided 9276, provisional) | Signed, expiring meeting-point lists spread among strangers; count links per device, not per IP |
| mid | Name look-alike block widens every occupation; name price depends on locally held receipts; `TEAM_ACCOUNT` still accepted as fee payee (owner's decision 15.12.: fees paid there before stay valid; tests test_names_free/test_names_fee_older pin it; kept) | Look-alike only as warning; day price in the certified body; drop the Team payee for every network after 15.12. |
| mid | Web wallet: the gateway operator delivers the code that holds the key | Signed, hash-checked bundle / install as app |
| mid | Unrelated Android publishers (own app id) never get a chip place | Package names as a net rule instead of in the code |

Not a hole (checked): hub, explorer (local only), core API (127.0.0.1, HMAC, replay protection), genesis issuer key discarded,
rollback protection of updates, `fraud.py`, `transfer.py`; «invented fees/tickets mint up to 21 YB» (open in memory dc24) is
reported as refuted by the reviewer for 0.133 (not re-run by me): voters compare tickets and fees exactly with their own view.
