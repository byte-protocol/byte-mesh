# Ranking protection (BYTE Search)

Goal: content that people really download, watch and republish rises; faked signals do not. No central instance.
Terms: **Relay** = pass network traffic on (earns), **Share** = send to a person / social, **Publish** = put into the
network, **Republish** = serve your own copy of a respected publication.

Code: `mesh/rank_guard.py` (pure functions, no network). Simulation: `sim/ranking_sim.py`. Tests: `tests/test_rank_guard.py`.
The net-flow signal (delivered minus received copies, signed receipts) is produced by the search code; this module
weighs those receipts. It does not touch that code: integration is one call (`Guard.scores(...)`), see section 5.

## 1. Attack catalogue (red team)

Effort: L = hours/free, M = days or some money, H = real cost per node. Effect = in the current model (net flow, receiver
weight by age/uptime/relay/diversity) *without* the protections below; the simulation measures it in the naive column.

| # | Attack | Effort | Effect now | Protection |
|---|--------|--------|-----------|-----------|
| 1 | **Star**: one fake delivers to 100+ fresh fakes (net flow of the centre is positive) | L | high unless receiver weight catches it | trust graph: fresh fakes have no real relay work with old nodes, weight 0 |
| 2 | **Chain / cycle** (net 0, trapped) | L | none | already caught by net flow |
| 3 | **Sleeper sybils**: many fakes created early and "aged", later all fetch spam | M | very high (age alone passes) | age is not enough; trust needs real relay work that reaches seed nodes; fakes only work for each other |
| 4 | **Trust farming**: attacker relays honestly for a few real nodes, hangs hundreds of fakes on its own node | M | high | trust walk splits the attacker's trust over all its children (a fake gets about 1/900 of it); fixed scale from real counterparts of the seed nodes |
| 5 | **Rented / bought real nodes** (owners sell their fetches) | H | high | once per receiver and file, dwell, group diversity, burst cap, decay; cost grows linearly with nodes. **Residual risk**, see section 4 |
| 6 | **Click farm** of real low-quality devices | M | high | low trust (weakly connected), dwell, diversity |
| 7 | **Receipt forgery / replay** | M | high if receipts are unchecked | receipt carries the receiver's signature over (file hash, sender, receiver, day); replay = same key on same file counts once (`once`); forgery needs the receiver key |
| 8 | **Self-fetch over own devices** | L | high | own devices are paired by signed certificates (mesh/owndevices.py): same owner counts as one receiver; a device gets trust only through real third-party relay |
| 9 | **Hash spam / variants**: same file, a few bits changed, each variant gets signals | L | medium (splits, but floods the list) | perceptual hash clustering: all signals add up on ONE entry, the first publisher |
| 10 | **Content theft**: re-publish a popular video as own with a boost | L | high | earliest signed publication in the cluster is the canonical entry; the thief's copy does not outrank it |
| 11 | **Keyword stuffing** in title/text/metadata | L | high in text relevance | BM25 with saturation and a per-document cap; popularity does not come from text; stuffed pages without real fetches stay at text score only (design, code in the search branch) |
| 12 | **Clickbait** title/thumbnail: many clicks, nobody watches | L | high | weight times completed share (dwell); a click-away counts about 0 |
| 13 | **Tiny files / card size abuse**: floods of micro files, oversized cards | L | medium | one receipt per receiver and file, minimum payload per counted fetch (bytes, not clicks), card size cap (not built) |
| 14 | **Burst before measuring** | M | high | per-day gain capped relative to the current weight, decay |
| 15 | **Smear competitors**: false reports, eclipse of neighbours | M | medium | a report never lowers a score alone; only signed negative evidence from trusted nodes (e.g. malware proof); against eclipse ask random nodes in several groups (design) |
| 16 | **Relay-earnings farming**: generate own traffic to be paid as a relay | M | money | proof of bandwidth: pay only for traffic with a third-party signed receipt from a trusted receiver; self-traffic nets to zero; daily payout ceiling per node (design) |
| 17 | **Botnet** (many real devices in many networks) | H | high | botnet devices have no relay trust; dwell + trust weight; weak spot only hijacked *trusted* devices (see 5) |
| 18 | **Buy rank with coin stake** | H | n/a | no pay-to-rank is built; see open question |

## 2. Mechanisms (`rank_guard.py`)

* **trust**: personalised PageRank (EigenTrust style) over the graph of real relay work, restart at old seed nodes.
 Receiver weight 0..1 = trust / (0.5 x median trust of the seed nodes' real counterparts). The scale is NOT the median of
 all nodes, otherwise a flood of fakes pulls the reference down (the first version of the simulation failed trust
 farming exactly this way). Practical: yes, local computation; the edges come from receipts a node already has. Needs a
 signed, small seed list (founder nodes), the same trust anchor as the ranking bundles of the search.
* **once**: one receiver counts once per file. Practical: trivial.
* **dwell**: weight times share of the file really fetched or watched. Practical: the player/fetcher must put the share
 into the signed receipt; a lying receiver is limited by trust.
* **diversity**: receivers of one coarse network group count with the square root of their sum. The group is a salted,
 truncated token (no IP, not linkable across nodes). Practical, privacy friendly.
* **burst**: gain per day <= max(3, 2 x current weight). Practical.
* **decay**: half-life 14 days. Practical.
* **cluster**: identical content hash = same content, the first publication is the original, later ones are republications
 that count for the original (no own rank, no own authorship). **Only exactly identical files**: no
 similarity detection, no false alarms. Built in Shares: signed card field `hash` = `c:` + hash of the chunk hashes
 (`shares.content_key`), the finder shows only the original (`Finder._originals`). The original is the one this node
 learned of first (ties: older claimed time): there is no ledger timestamp yet, a claimed time can be forged.
* Only designed, not built: proof of bandwidth (16), card size cap (13), signed negative evidence (15), publisher
 reputation, small coin deposit.

## 3. Simulation result

400 honest nodes (15 seed nodes), 80 organic files of different quality (ground truth), 8 attacks, seeded. Precision@10 =
share of the 10 best-ranked files that are among the 15 best organic ones. Run: `python sim/ranking_sim.py`.

| attack | naive P@10 / spam in top 10 | protected P@10 / spam in top 10 |
|---|---|---|
| none | 1.0 / 0 | 1.0 / 0 |
| star (1500 fakes) | 0.9 / 1 | 1.0 / 0 |
| sleepers (900) | 0.0 / 10 | 1.0 / 0 |
| rented real nodes (40) + click farm (300) | 0.0 / 10 | 1.0 / 0 |
| variants (60) | 1.0 / 0 (best spam at rank 30) | 1.0 / 0 |
| theft | 0.9 / 1 | 1.0 / 0 |
| burst | 0.5 / 5 | 1.0 / 0 |
| trust farming (900 fakes) | 0.0 / 10 | 1.0 / 0 |
| clickbait | 0.5 / 5 | 1.0 / 0 |
| **all together** | **0.0 / 10** | **1.0 / 0** |

Ablation (all attacks, one protection off): without trust 0.1, without dwell 0.5, without once 0.9, the others still 1.0
because trust already catches most. Each is kept as defence in depth (cluster, diversity, burst, decay matter for attacks
with *real* nodes, where trust cannot help). Used alone, trust reaches 0.5 and every other protection is below 0.2: none
is enough alone. The tests also pass on seeds 7, 11 and 23.

## 4. Residual risks and limits

* **Rented real, trusted nodes** are the strongest attack: with 40 and 100 rented nodes the protection holds in the
 simulation, with 200 it breaks (P@10 0.2). Defence is cost (200 real long-lived nodes with real relay work, each counted
 once per file) and the daily burst cap; further idea, not built: lower the trust of nodes whose receipts correlate
 (same files in the same hours).
* The simulation rests on my own assumptions (quality drives fetch and dwell). It shows the mechanisms work against the
 modelled attacks, not that no attack exists. Thresholds (0.5, 14 days, 8 bits) are first values, to be tuned with real data.
* Small networks: with few seed nodes the trust graph is thin; start with the founder nodes as seeds.

## 5. Integration (done in branch ranking-schutz-suche)

`mesh/finder.py` (Reshares) now uses the module: receiver weight = min(age weight, trust weight) as soon as seeds exist
(own node id + `search_seeds` in the node config; without seeds behaviour is as before), and every delivered copy fades
with a 14-day half-life. Test `test_aged_sleepers_are_caught_by_trust`: 300 aged fakes beat a real Share without trust
(score 2.38 vs 1.07) and score 0.0 with trust (the real Share keeps 0.67). Identical republications count for the original (test `test_identical_copy_counts_for_the_original`). Not yet wired because the
receipts carry no such fields: dwell, network group, daily burst cap (the module supports them, the receipt format needs
`dwell` and `group` first).

## 5b. Net flow as the main signal (10.12., the maintainer's decision)

Popularity of a file = sum over nodes of trust(node) x log2(1 + positive net), net = weighted copies the node delivered
minus the one it received itself (only identical files count as copies, signed receipts only). Chains and rings give every
node net ~0, a hub that feeds many gets log credit only, spreading with branching adds up. The trust walk (option A) is now
only the WEIGHT of the nodes (star of fresh fakes = weight ~0). Code: `rank_guard.Guard._netflow`, finder `Reshares.score`.
B (deposit) and C (bandwidth proof) are NOT built.

`python sim/ranking_sim.py`: columns naive / before (receiver sum, no flow) / with net flow, P@10 / spam in top 10 / best spam rank.
Gains: chain and ring over trusted rented real nodes (before 0.9 with 1 spam, now 1.0, none in the list), all attacks
together (0.1 -> 0.5; 5 seeds: 0.0-0.1 -> 0.0-0.5). Unchanged (already 0 by trust): chain/ring/star of fresh fakes, aged sleepers, trust farm, theft.
WHERE IT BREAKS: rented real nodes that imitate organic spreading (tree with branching 3): net flow is not better than the
old sum, in the sim worse (40 nodes: P@10 1.0 -> 0.7; 100 nodes: 0.9 -> 0.1; 200: 0.0 both), also fast variants/burst.
Net flow cannot tell a rented tree from a real one; that needs correlated receipts or paid proof (B/C), not built.
Sim caveat: the sim's spam is newer than most organic files, so decay favours it (without decay P@10 is 1.0 in the combined run).

## 6. Options and recommendation

* **A: trust walk + weighting (built, default)**: free for users, no coin, works from the first node; weak against 200+
 rented real nodes.
* **B: A + small coin deposit per publisher** (returned if the publication is not reported for malware/theft): stops mass
 spam and thieves further, but blocks newcomers and needs ledger work. Recommendation: not now.
* **C: A + proof of bandwidth for relay pay**: pay only for traffic with a third-party signed receipt; protects the
 earnings more than the ranking. Recommendation: with the relay payout, later.

## 7. Next steps (not started, ranking is not a priority before there are users)

1. Original by ledger timestamp instead of first-seen; normalised hash for web pages (without timestamps/tracking).
2. Similarity detection (perceptual hash for images/video, simhash for text), separately and without false alarms
 (`rank_guard.HAMMING_MAX` is 0 on purpose; `cluster_files` is ready for it).
3. Receipts with `dwell` and `group`, then wire burst cap and diversity into the finder.
4. Tune thresholds with real data; counter-measures against 200+ rented real nodes (correlated receipts).
5. Keyword stuffing, report abuse, proof of bandwidth, publisher deposit (see catalogue, only designed).
