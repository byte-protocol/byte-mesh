"""The round reward in the running node (stage E2 of byte docs/GENESIS-DISTRIBUTION.md, task 06ed, owner 15.12.2026
23:27 «wie ein echter Start»): beacon transport, wage tickets, settlement. The rules themselves are mesh/reward.py and
mesh/lottery.py; this module only runs them on a node.

- BEACON: a node that relays (its Relay switch on) publishes, during round r, its commitment for round r+1 and the
  reveal of its commitment for round r, signed with its ACCOUNT key (the draw picks accounts). Messages travel as
  {"type": "beacon", "list": [...]} to every link; a node passes on what was new to it. A new link gets the messages
  of the last KEEP_ROUNDS rounds once per peer, a link that comes back only the rounds since the last hand-over
  (history is taken only for rounds the node has not settled yet).
- BEACON IN TIME (task 96c3, finding of 61b2/7bad on 17.12.2026; the same rule as the wage tickets, K1): a commitment for
  round r moves seed_r on THIS node only if it arrived here while round r-1 ran (`heard`, the round of arrival, saved
  in rounds.json `cheard`; lottery.Beacon.timely). The history once took a commitment at any time: whoever saw the
  honest reveals of round r could try nonces offline, then feed the matching commitment as history and pick the seed.
  A late commitment stays a valid message (its reveal travels on, its place counts for the committee, `seen`), but it
  is no input of the seed, the closing list or the body, and a confirmer never votes for a body over it, also when
  the proposer carries it (`incompatible`). A node that comes late derives nothing from its own view anyway: it
  mints the certified bodies, which carry the seed and the closing list (CERTIFICATES TRAVEL below).
- CHIP SIGNATURE (audit 16.12.2026 K3, task e6fa; owner 17:26 «Teil 1 ist gut»): a phone whose place comes from its
  key attestation (mesh/attest.py) must let the CHIP key sign its commitment and its reveal too (field «chip», the same
  text the account signs). The node hands the texts to the app (chip_texts), the app signs them in the keystore and
  hands the signatures back (chip_signed); only then the messages go out. The closing list of a round (`closing`) holds
  a phone only when both messages of that round carry a valid chip signature: the place lives while the app runs with
  the key, a record collected once is worth nothing. A PC with a TPM binding and lab places need no chip signature (the
  TPM place is the enrolled chip itself, mesh/places.py).
- WAGE TICKET: once per round, in its second half (when every node has settled the round two back, so the money of the
  ticket is covered everywhere), a node with the setting `wage_ticket` (units, default 0 = off since 0.89, the owner
  21.12.2026 22:41; at least lottery.MIN_LOT = 1.00 BYTE when set) and enough secure balance pays one ticket INTO the
  rule account (reference «route:<r>»). Taking part in the control channel is the lot (lottery.PLACE_LOT: every chip
  place of the closing list weighs 1 B for free each round, a device with 0 balance earns from its first round). After the round the
  closing seed draws three relays for it and the rule pays it out to them (lottery.route_payouts); a relay's part of the
  80 % relay pot is what it got from tickets. Nothing is capped: the amount is the owner's setting.
- IN TIME (audit K1): a ticket for round r counts only if THIS node held it in its list during round r (`heard`, the
  round in which the ticket entered the ledger here; saved in rounds.json). seed_{r+1} is revealed in round r+1, so
  nobody can wait for the seed and then pay a ticket that is drawn onto his own places (grinding fresh accounts: three
  chip places took 100 % of the relay pot with one late ticket of any size). A ticket heard later is a valid payment
  into the rule account, but it is no ticket: it stays there like a fee and joins a later round's reward.
- SETTLEMENT: round s is settled once round s+2 runs for SETTLE_DELAY: by then the reveals for s+1 (closing list) and the
  tickets of s have reached the neighbours. The node derives the round BODY (seed, closing list, places, tickets,
  stakes, fees) from its own list. Nothing is ever minted from an own view (task da90, generalprobe 4 on 16.12.2026: in
  the bootstrap every node minted its own view, rule receipts never travel, and the ledger split for good): the round's
  CHIP PLACES vote on the digest of the body (slot «rc:<round>», one chip = one vote, PlaceCommittee: the places of the
  body's closing list and of every account seen revealing in rounds s-1 to s+1), a certificate with more than 2/3 of
  them fixes the inputs, and every node mints exactly the certified body, also a node whose own view differed (it
  adopts the certified inputs; the body carries everything the derivation needs). The same rule from round 0 on, with
  or without stake (owner 15.12. 17:15: no special phase). Only a round without any chip place (no relay can be paid)
  is certified by the stakers of its epoch (audit K4); without either it mints nothing. No certificate = the round mints
  nothing anywhere (consistency before liveness); the round stays «open» and a late certificate still mints it. A
  voter signs one digest per round (never two, also across restarts).
- CERTIFICATES TRAVEL (task da90): a certificate carries the reveals of rounds s-1 to s+1 and the attestation records of
  its phone places (`seal`), so a node of another view checks it without asking anybody; every node passes every
  well-formed certificate on once, also one it cannot check yet (`first_sight`, `pending`, tried again every quarter
  round); certificates are kept until a checkpoint covers their round (archive rounds_certs.jsonl) and handed to every
  new link once per peer, so a node that comes late mints the whole history from them. The archive is the ONLY copy on
  disk of a certificate (task b2dd): rounds.json carries a certificate only while its archive write failed, and the
  votes only of rounds without a certificate; before, every save wrote the two days of certificates and votes again
  (8.9 MB about eight times a minute on the owner's PC, 2.8 GB in 101 minutes, about 40 GB a day).
- PROPOSER (lab 16.12.2026 run 3: six confirmers in three views of round 12, none above 2/3, the round stayed open):
  every voter voting for its OWN view first can never converge. So every voter of the round gets a PROPOSER TIME
  (sha256 of network, epoch, round and the voter's PLACE since task 4de8, so k accounts of one chip share one time:
  nobody chooses it; spread over PROPOSER_SPREAD rounds after the round is due). It depends on the voter alone, never on the committee a node sees (task da90: the places of a round differ
  between views). Only a voter whose time has come asks for votes on its body; a confirmer votes for the proposer's body when it can
  VERIFY it here after the catch-up (`incompatible`): every revealer's commitment and reveal with the chip signatures,
  the seed over exactly those reveals, the closing list = the chip-signed revealers (never without the voter's own
  timely reveal, task 4de8), every place as known here, every ticket a wage ticket of the round heard in time HERE
  too (task 4de8: a late ticket the proposer carried was the K1 grinding again), stakes and fees as here. The ask carries the proposer's own vote (`pv`), so nobody can ask in a proposer's name. The ask
  also carries the commitments of the body's revealers: a confirmer that missed a REVEAL can still verify the body,
  but a commitment it did not hear in time does not count (task 96c3: the proposer could have made it after the
  reveals). Honest limit: a proposer presents its own view and may leave out reveals it holds (one bit of seed bias
  per left-out reveal, the same bias a withheld reveal always had); a confirmer that was away while the commitments
  of round s+1 went out cannot verify the bodies of round s (it mints them from the certificate); and a confirmer
  that voted for a proposer whose body fell short of 2/3 kept its vote (it never signed two digests), so a round
  stayed open for good when the first proposer's body verified for some but not for enough of the places: that was
  generalprobe 6 (below, TWO STEPS).
- TWO STEPS (task gp7, generalprobe 6 on 21./22.12.2026: rounds 11, 13, 17 and 20-151 of the real network stayed open
  for a day; the PC and the Phone F phone, the only two places of round 11, had each voted for its own body first
  («1 of 2 places on my inputs, 2 proposers so far»), and from round 23 the Phone A phone, back from a day alone behind
  CGNAT with its own rounds, stake and tickets, refused every body of the other two while they refused its own). A
  binding vote is given only when it is KNOWN that enough places can verify the body, so nobody is ever stuck on a
  body nobody else accepts: (1) the proposer asks in its SLOT (its place's drawn time in the current LAP of a round
  after the round is due; a new lap every round) for PREVOTES: a signed «I can verify this body in this slot», not
  binding; (2) with prevotes of at least two thirds of the places (a POLKA) the proposer asks again, polka attached,
  and now every place that verifies the body gives its binding VOTE for this slot; the certificate holds votes of one
  slot. A place that has voted is LOCKED on that body: in later slots it prevotes only that body, unless the proposer
  shows a polka for another body from a slot at or after the lock (then the lock moves); it never acts in a slot lower
  than the last one it prevoted in (slots are ordered by lap, then draw). Why this is safe (Tendermint's rule, the
  proof in docs/REWARD.md §19): a certified body has votes of at least two thirds of the places, so with fewer than a
  third faulty a majority of the honest places is locked on it and no polka for another body can ever form again. Why
  it is live: a proposer whose body nobody else verifies locks nobody (no polka, no vote), and the next proposer's body
  gets the prevotes of everybody who can verify it. A proposer that is locked proposes the body of its lock with the
  polka it locked on.
- FIRST LAP SYMMETRIC (security audit 6373 B1, task 3812, docs/REWARD.md §32): the body check of `incompatible` is
  one-way (every ticket and revealer IN the body must be known and timely here; what the body LEAVES OUT is not
  missed) so that a body without a message one place heard late still certifies (gp7). The price: a proposer that
  knows seed_{s+1} could leave out the wage tickets drawn onto other places (their money stays on the rule account)
  and up to a third of the revealers. So in the first SYMMETRIC_LAPS lap(s) after a round is due a body must also
  carry EVERY ticket and every reveal heard in time here («a ticket heard in time here is left out», «a reveal heard
  in time here is left out»); every place proposes its full view once in that lap, so agreeing honest places certify
  there and a dropping proposer gets no one-way hearing before them. From the next lap on the one-way check of gp7
  applies: where honest views really differ, the round waits one lap (one round), not a day.
- AT LEAST TWO THIRDS (task gp7): the chip places' threshold is ceil(2n/3) places («at least two thirds»: 2 of 3,
  3 of 4, 4 of 6), not floor(2n/3)+1 («more than two thirds»: 3 of 3, 3 of 4, 5 of 6). Both tolerate fewer than a
  third faulty places (two sets of ceil(2n/3) places share at least n/3 places, one of them honest when fewer than a
  third are faulty, and an honest place never signs two digests in one slot); the former differs only when n is a
  multiple of three, where the latter needed EVERY place in a network of three (one phone away or of another view
  blocked every round, generalprobe 6). The stake committee of payments keeps «more than 2/3 of the stake» (the owner
  14.12.2026 21:21, notary.Committee).
- MINTING: the rule receipts of a round are new BYTE (owner 16.12.2026 11:44, task 85c1): the circulation starts at 0
  and grows round by round up to the cap of the rule (1.585 ZB since 0.125, 21 YB in old networks; reward.reward, balance.Ledger._rule_covers); fees paid to the rule join the
  next round's reward (15:07).

Honest limits (named in docs/REWARD.md §10, §13 and §19): a round needs at least two thirds of its chip places online
and agreeing (two of three; a round that stays open mints later, when they are back); a node cut off from everybody
for more than the window of three rounds sees only itself and may certify its own rounds alone, a late node without a
view may take a one-chip forgery first: both heal by the fork choice (`_replace`) when the real certificate arrives
(two of three places replace the one; in a network of TWO places two islands of one are symmetric and nothing decides
between them); an old phone batch that shares one place may sign two digests through two of its phones (the place
counts for both); places whose views are PAIRWISE incompatible (every body holds something another place heard late)
leave the round open until a body everybody can verify is proposed; a vote request carries the asker's reveals and
tickets so that a confirmer which merely missed a message can catch up before it votes; the node does not route data
over the drawn relays of its ticket yet (the ticket pays them without the data ride).
"""
import base64
import hashlib
import json
import os
import secrets
import threading
import time

from . import attest, fairnet, lottery, notary, places, reward, units

KEEP_ROUNDS = 288              # beacon messages kept (two days of 10-minute rounds)
PAID_DAYS_KEEP = 14            # day buckets of the round reward kept in rounds.json (today / 7 days of the app, task 909d)
SETTLE_BACK = 288              # a node that was off settles at most this many missed rounds when it comes back
LATE = lottery.LATE           # «heard round» of a ticket (or commitment) this node never saw arrive: never in time
PROPOSER_SPREAD = 1.0          # the voters' proposer times are spread over this many rounds after due_at (audit K4 liveness)
SLOT_MIN = 0.25                # every proposer slot lasts at least this share of a lap (task 1999: the last-drawn place of
#                                generalprobe 7's round 0 drew 1.00, its slot was 0 s long in every lap, the round stayed open)
PLACE_WINDOW = 3               # the places of a round's committee: revealers of rounds s-1, s and s+1 (task da90)
PLACE_MEMORY = 144             # (= reward.DAY_ROUNDS of the network, units.on_change below) task fed9: a chip place seen revealing in the last day is REMEMBERED: it counts for the checkpoint
#                                committee (notary.CheckpointCommittee) and a round without any place on its list is not handed to the
#                                stakers while such places are remembered (an island of one device minted and checkpointed alone on 25.12.2026)
MIN_PLACES = notary.MIN_PLACES  # task 0242 (31.12.2026, docs/REWARD.md §39): a node that knows FEWER than two distinct attested chip
#                                places (remembered or on the body's closing list) certifies nothing: its round committee is `lone`
#                                (threshold at least MIN_PLACES, never reached alone), it never falls back to the stakers' committee of
#                                its own list, it gives no checkpoint vote. It waits for a link (the neighbour's beacon brings the
#                                places) or a resync. A new network starts when its first two places reveal in one round: both see
#                                two places, 2 of 2 certify round 0. The phone that had never linked to anybody (31.12.2026, task
#                                ae51) knew no place but itself after a restart, fell to the stakers (itself), minted every open
#                                round alone (32 EB each) and froze itself with a checkpoint «certified by 1 confirmers».


@units.on_change
def _rescale_memory():
    global PLACE_MEMORY
    PLACE_MEMORY = reward.DAY_ROUNDS

ASK_MAX = 4                    # open rounds the node works on per tick (proposals, certificate requests), newest first (task 9c9d)
SYMMETRIC_LAPS = 3             # task 93e2: 3 (was 1, task 3812); task 3812 (audit B1): laps in which a body must carry EVERY ticket/reveal heard in time here
#                                (symmetric check); from this lap on the one-way check of gp7 holds (liveness). One lap: every
#                                place proposes its full view once per lap, so agreeing honest places certify in lap 0 and a
#                                dropping proposer is refused there; a second lap would only delay the gp7 repair of really
#                                different honest views by another round, while the dropper's own slot comes anyway.
STUCK_LAPS = 6                 # a round open for this many laps (its places disagree for good) is asked once per round, not every quarter
STUCK_WARN = 4                 # rounds without any certificate before the node says so (History line once an hour, status `stuck`; task b235)
STUCK_WARN_S = 3600            # ... and how often it repeats the line while it goes on
PENDING_CERTS = 256            # round certificates this node could not check yet, kept for another try
DOUBT_ROUNDS = 2               # «committee:body» (task 0d72): a certificate whose body leaves out a chip place THIS node saw revealing
#                                in the window waits this many rounds after round s for a stronger one (more places) before it is
#                                taken all the same; the rule is deterministic, the doubt is only a delay
# ISLAND HEALING (task 4357, 31.12.2026): a place whose stake view (the `stakes` of its bodies) is held by FEWER proposer
# places than another view in each of the last VIEW_ROUNDS open rounds is the minority: its ledger lacks money the places'
# majority holds (a cut-off node that certified rounds alone, a lone checkpoint, a stale build), and no round can certify
# while it sits in the places' two-thirds. It resyncs (node.resync: the ledger anew from the network's certificates, the
# own counter kept) instead of refusing every body for good. Never for a view of a single other place.
VIEW_ROUNDS = 3
VIEW_MIN_PLACES = 2
HISTORY_PAGE = 256             # archived certificates a neighbour without a checkpoint gets per ask (task 909d)
HISTORY_HAVE = 4096            # rounds an asker names as already held
HEAL_BACK = 96                 # rounds BELOW my own checkpoint whose certificates a new peer gets once, so a fork under it heals
#                                (30.12.2026, task c95d: the PC held a one-vote round 208, the entry point a two-vote one under
#                                its checkpoint and never handed it over; stakes then differed for good, no round certified)
# A live commitment for round r that arrives in the first COMMIT_GRACE_S of round r (sent in r-1, delayed at the boundary)
# still counts as heard in r-1 HERE (task dc24, docs/REWARD.md §24 item 4: before, it was late for ever and the place
# «not heard in time here» for the whole round; with two places every such hiccup cost the round). A local tolerance
# only: `heard` is this node's own judgment of arrival (§14), what the places agree on stays the certified body. So that
# the window opens no hole of §14 (a commitment made AFTER the honest reveals of r were seen), this node publishes its own
# reveal for r only REVEAL_DELAY_S = 2 x the grace into the round; nodes of 0.116 and older publish at their first tick.
# Capped at a twentieth of the round for short lab rounds.
COMMIT_GRACE_S = 5.0
FUTURE_ROUNDS = 2              # a beacon message for a round further ahead than this is dropped (security audit 6373)
REVEAL_DELAY_S = 2 * COMMIT_GRACE_S
EQUIVOCATIONS_SHOWN = 32       # entries of `equivocations()` listed in /api/status (evidence only, nobody is punished: owner's call)


class PlaceCommittee(notary.Committee):
    """The confirmers of a ROUND: its chip places, one chip = one vote (task da90; generalprobe 4 on 16.12.2026 split the
    ledger because rounds without a stake were minted from every node's own view). The accounts of a place may all sign,
    the place counts once; AT LEAST TWO THIRDS of the places fix the round (ceil(2n/3): 1 of 1, 2 of 2, 2 of 3, 3 of 4,
    4 of 5, 4 of 6; task gp7, see the module text: as safe against fewer than a third faulty places as «more than
    2/3», and a network of three places no longer needs every one of them). Who counts: the places of the body's closing
    list and of every account this node saw revealing in rounds s-1, s and s+1 (PLACE_WINDOW), so a body that leaves
    honest places out, or a node that lost its links a moment ago, can never reach the threshold on its own."""

    def __init__(self, network: str, epoch: int, placed: dict):
        self.network, self.epoch = network, int(epoch)
        self.placed = {a: p for a, p in placed.items() if isinstance(p, str) and p}
        self.weights = dict.fromkeys(self.placed, 1)
        self.total = len(set(self.placed.values()))
        self.threshold = (self.total * 2 + 2) // 3
        # task 0242: fewer than MIN_PLACES distinct places known = `lone`: the threshold is MIN_PLACES, so the votes this
        # node can gather alone never certify; `active` stays with the places (the round waits open for a link)
        self.lone = self.total < MIN_PLACES
        if self.lone:
            self.threshold = MIN_PLACES

    def weight(self, notaries) -> int:
        return len({self.placed[n] for n in set(notaries) if n in self.placed})

    def share(self, notary) -> float:
        return 1 / self.total if self.total and notary in self.placed else 0.0

    def largest(self) -> float:
        return 1 / self.total if self.total else 0.0


def round_rid(s: int, slot=None) -> str:
    return notary.round_rid(s, slot)


def slot_order(slot) -> tuple:
    """The order of proposer slots: by lap, then by the proposer's draw (`Rounds.slot_key`: «<lap>.<draw hex>»). A slot
    this node cannot read sorts lowest."""
    try:
        lap, draw = str(slot).split(".", 1)
        return (int(lap), draw)
    except (ValueError, AttributeError):
        return (-1, "")


def _rid(q) -> str:
    return f"{q['from']}:{q['counter']}"


def is_wage_ticket(q) -> bool:
    return (isinstance(q, dict) and q.get("to") == reward.RULE_ACCOUNT and type(q.get("counter")) is int
            and isinstance(q.get("from"), str) and lottery.parse_route_reference(q.get("reference")) is not None)


def is_relay_receipt(q) -> bool:
    """A paid relaying receipt («relay:<r>:<nonce>») that weighs a relay in a round body's `traffic` (task b4d1)."""
    return (isinstance(q, dict) and isinstance(q.get("from"), str) and type(q.get("counter")) is int
            and lottery.parse_reference(q.get("reference")) is not None)


class Rounds:
    def __init__(self, node):
        self.k = node
        self.lock = threading.RLock()
        self._save_write = threading.Lock()   # the file write of save(), after the round lock (task a316)
        self._save_seq = self._saved_seq = 0
        g = node.ledger.g if node.ledger else {}
        self.on = bool(g) and g.get("kind") == "fair" and type(g.get("start")) is int
        self.start = g.get("start", reward.START)
        self.round_s = fairnet.round_s(g)
        self.delay = min(30.0, self.round_s / 4)       # settle round s this long into round s+2
        self.ticket_at = max(self.delay * 2, self.round_s / 2)   # buy my ticket after everybody settled the round before
        self.network = node.ledger.network if node.ledger else ""
        self.beacon = lottery.Beacon(self.network, bind=fairnet.commit_node(g))   # «commit:node» (task 3812)
        self.path = os.path.join(node.data_dir, "rounds.json")
        self.cert_path = os.path.join(node.data_dir, "rounds_certs.jsonl")   # every round certificate, appended (task da90)
        self.nonces = {}           # round -> nonce hex (my commitments)
        self.msgs = {}             # round -> {account: {"c": commit, "v": reveal}}
        self.settled = -1          # last round this node attempted to settle (minted, or open for its certificate)
        self.tickets = {}          # round -> receipt id of my wage ticket
        self.paid_out = {}         # round -> units this account got from the rule
        self.paid_out_roles = {}   # round -> {role: units}: the staking share of a round apart from its place lot (task 16d3)
        self.orphans = []          # reveals whose commitment has not arrived yet
        self.parked = {}           # wage tickets whose money has not arrived here yet
        self.heard = {}            # wage ticket id -> round in which it entered the ledger here (audit K1)
        self.open = {}             # round -> body awaiting the confirmers' certificate (audit K4)
        self.votes = {}            # round -> {"cur": slot, "pre": {slot: my prevote}, "vote": {slot: my vote}, "lock": {...}}
        #                            (task gp7: one prevote and one vote per slot, locked on the body I voted for)
        self.certs = {}            # round -> round certificate minted here
        self.unarchived = set()    # rounds whose certificate the archive refused (disk): rounds.json keeps those until it takes them (task b2dd)
        self.asked = {}            # round -> last time I asked the confirmers for votes
        self.asked_slot = {}       # round -> the proposer slot I asked in last (task 1999: a slot is used the moment it begins)
        self.want_chip = {}        # id -> {"kind", "round", "m", "text"}: my beacon messages waiting for the chip's signature
        self.chip_ok = {}          # (round, account) -> bool: both beacon messages carry the chip key's signature
        # one place per device (owner 15.12.2026 23:39): TPM-bound accounts are their device, all others one place
        self.place_of = places.device_place_of(self.network) if self.network else (lambda a: None)
        self.chip_key_of = lambda a: None   # node._wire_places: attest.Book.chip_key (phones with an attested place)
        self.take_attest = lambda recs: 0     # node._wire_places: attestation records a certificate carries
        self.attest_records = lambda accounts: []   # node._wire_places: the records of these accounts (for my certificates)
        self.pending = {}          # round -> certificates I could not check yet (a place or a reveal not here yet)
        self.seen_certs = set()    # digests of certificates passed on already (forwarded once, also when not checkable here)
        self.sent_certs = {}       # peer id -> highest round whose certificate this peer got from me (a flapping link
        #                            does not get the whole history again)
        self.sent_heal = set()     # peers that got the certificates below my checkpoint (HEAL_BACK) in this run
        self.sent_hist = {}        # peer id -> round up to which this peer got the beacon history from me (release watch
        #                            run 6, task 9c92: a link that comes back gets the rounds since, not 288 rounds again)
        self._resent = 0.0         # last time my own beacon messages went out again
        self.clock = time.time     # the proposer times (tests set it)
        self.inputs = {}           # round -> what the settlement saw (seed, closing list, tickets): compare across nodes
        self.healed = False        # heal_minted ran (once, at the first tick: the ledger is fully loaded by then)
        # what the rule paid me SINCE ROUND 0, by role and in all (task 909d): a checkpoint deletes the receipts and
        # rounds.json keeps paid_out for two days only, so the app's «where your BYTE come from» showed one round
        self.paid_roles = {}       # role -> units (relay, confirm, route, start)
        self.paid_total = 0
        self.paid_known = False    # False = rounds.json of 0.104 or older: rebuilt once from the archive (rebuild_paid)
        self.paid_days = {}        # local day (YYYY-MM-DD, by the round's start) -> role -> units: today / 7 days (task 909d)
        # the part of all this that came from FEES (reward.fee_part, task e5bb); the rest is issuance (new BYTE)
        self.paid_fee_roles = {}   # role -> units
        self.paid_fee_days = {}    # day -> role -> units
        self.paid_out_fee = {}     # round -> role -> units
        self.wall = time.time      # the wall clock of the beacon window (the grace at the round boundary, the reveal delay; tests set it)
        self.grace = min(COMMIT_GRACE_S, self.round_s / 20)   # task dc24: a live commitment this late into its own round still counts
        self.new_certs = []        # certificates my own vote completed (task dc24, A): the node drains and spreads them
        self.double_votes = {}     # (round, place) -> [vote, vote]: a place that signed two bodies in one slot (evidence, task dc24)
        self.views = {}            # round -> {stakes key: set(place)}: whose bodies carried which stake view (island healing, task 4357)
        self._load()

    # ---------- state ----------
    def _load(self):
        """rounds.json (the last two days of state), then ALWAYS the certificate archive (task dc24, D: a missing, corrupt
        or foreign rounds.json skipped `_load_certs` too, so the archive was ignored, heal_minted healed nothing and the
        settlement opened old rounds again)."""
        try:
            self._load_state()
        finally:
            self._load_certs()

    def _load_state(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return
        if d.get("network") != self.network:
            return
        self.nonces = {int(r): n for r, n in d.get("nonces", {}).items()}
        self.settled = int(d.get("settled", -1))
        self.tickets = {int(r): t for r, t in d.get("tickets", {}).items()}
        self.paid_out = {int(r): int(a) for r, a in d.get("paid_out", {}).items()}
        self.paid_out_roles = {int(r): {str(k): int(v) for k, v in (m or {}).items()} for r, m in d.get("paid_out_roles", {}).items()}
        if isinstance(d.get("paid_roles"), dict):
            self.paid_roles = {str(k): int(v) for k, v in d["paid_roles"].items()}
            self.paid_total = int(d.get("paid_total", 0))
            self.paid_known = True
            if not isinstance(d.get("paid_days"), dict):   # totals of 0.105 without the days: rebuilt once from the archive
                self.paid_known = False
        if isinstance(d.get("paid_fee_roles"), dict):   # a rounds.json without the split (0.130 or older): rebuilt once
            self.paid_fee_roles = {str(k): int(v) for k, v in d["paid_fee_roles"].items()}
            self.paid_fee_days = {str(k): {str(r): int(v) for r, v in x.items()} for k, x in (d.get("paid_fee_days") or {}).items() if isinstance(x, dict)}
            self.paid_out_fee = {int(r): {str(k): int(v) for k, v in (m or {}).items()} for r, m in (d.get("paid_out_fee") or {}).items()}
        elif self.paid_known:
            self.paid_known = False
        if isinstance(d.get("paid_days"), dict):
            self.paid_days = {str(k): {str(r): int(v) for r, v in x.items()} for k, x in d["paid_days"].items() if isinstance(x, dict)}
        self.heard = {str(k): int(v) for k, v in (d.get("heard") or {}).items()}
        self.open = {int(r): b for r, b in (d.get("open") or {}).items() if isinstance(b, dict)}
        # a vote of 0.99 or older (one dict with «rid», binding without a slot) is dropped: the certificates of that
        # form still count, but no node answers an ask of that form any more (task gp7)
        self.votes = {int(r): v for r, v in (d.get("votes") or {}).items() if isinstance(v, dict) and "pre" in v}
        self.certs = {int(r): c for r, c in (d.get("certs") or {}).items() if isinstance(c, dict)}
        heard = d.get("cheard")   # the round each commitment arrived here (a file of 0.76 or older has none: what it
        #                           held was taken under the rule before task 96c3, as if in time)
        for m in d.get("msgs", []):   # taken again without the time check: they were checked when they arrived
            h = None
            if isinstance(m, dict) and "c" in m and type(m.get("round")) is int:
                h = m["round"] - 1 if heard is None else heard.get(f"{m['round']}:{m.get('node')}", LATE)
            self._take(m, None, history=True, heard=h if type(h) is int else LATE)

    def _load_certs(self):
        """The certificate archive: every round certificate this node minted, so a node that links later gets the rounds
        it missed (rule receipts never travel alone; the certificate is their proof). A round a checkpoint covers is
        skipped, except the last KEEP_ROUNDS rounds: rounds.json held exactly those until task b2dd (the two days of
        state), so a restart holds the same certificates as before."""
        try:
            with open(self.cert_path, encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            return
        low = min(self._pruned(), self.now() - KEEP_ROUNDS - 1)
        last = {}
        for line in lines:
            try:
                x = json.loads(line)
                c = x["cert"]
                s = int(c["round"]["round"])
            except (ValueError, KeyError, TypeError):
                continue   # a line cut off by a crash
            if x.get("network") == self.network and s > low:
                last[s] = c   # the LAST line of a round wins: the fork choice (_replace) appends the stronger one after
        for s, c in last.items():
            self.certs.setdefault(s, c)   # rounds.json first: a certificate whose archive write failed is only there

    def wanted(self) -> tuple:
        """What a node WITHOUT a checkpoint asks its neighbours for (task 909d, node._ask_checkpoint): `since` = the last
        round up to which it holds every certificate from round 0, `have` = the rounds above it that it holds already.
        A neighbour answers from its archive (`archived`), so a stranger mints the whole history from the genesis on
        (rule receipts never travel; a stake is covered only by rewards this node derived itself), covers the stakers'
        stakes, derives the same committee and takes the next checkpoint after the committee check, with no trust in
        anybody. Up to 0.104 a neighbour handed a new link only the certificates after its own checkpoint, so a node
        that was nobody's own device and nobody's contact never covered a stake and never took a checkpoint (the Notebook
        on 22.12.2026, assistant memory byte-surface.md)."""
        with self.lock:
            since = -1
            while since + 1 in self.certs:
                since += 1
            have = sorted(r for r in self.certs if r > since)[:HISTORY_HAVE]
        return since, have

    def archived(self, since: int, have, limit: int = HISTORY_PAGE) -> list:
        """The certificates of rounds > `since` not in `have`, oldest first, at most `limit`: from the archive
        rounds_certs.jsonl, which holds every certificate this node ever minted, ALSO the rounds its own checkpoint covers
        (`_load_certs` skips those for the running node; a late neighbour needs exactly them). The last line of a round
        wins (the fork choice appends the stronger certificate after the weaker one)."""
        try:
            since = int(since)
            skip = {int(r) for r in (have or ())[:HISTORY_HAVE]}
        except (TypeError, ValueError):
            return []
        last = {}
        try:
            with open(self.cert_path, encoding="utf-8") as f:
                for line in f:
                    try:
                        x = json.loads(line)
                        c = x["cert"]
                        s = int(c["round"]["round"])
                    except (ValueError, KeyError, TypeError):
                        continue
                    if x.get("network") == self.network and s > since and s not in skip:
                        last[s] = c
        except OSError:
            pass
        with self.lock:   # rounds minted here but not archived yet (an archive write that failed), and the current ones
            for s, c in self.certs.items():
                if s > since and s not in skip:
                    last.setdefault(s, c)
        return [last[s] for s in sorted(last)[:max(0, int(limit))]]

    def heal_minted(self) -> int:
        """Every round whose certificate this node holds has its rule receipts in the ledger (task 6246, generalprobe 5:
        the PC lost power on 17.12.2026 14:58; rounds.json and the certificate archive of rounds 8-13 were on disk, the
        ledger journal after its 14:05 snapshot was not. The rounds counted as minted, so neither the settlement nor
        the same certificate from a neighbour minted them again, and rule receipts never travel: the PC stayed at 8
        rule receipts, the others at 18, for good). The certified body is the same for everybody and the derivation is
        deterministic, so the missing receipts are exactly the ones every other node holds; a round whose ledger holds
        rule receipts of ANOTHER body is left alone (that is the fork choice's business, never two bodies' money).
        Called once when the node starts (first tick). Returns how many receipts were minted again."""
        led = self.k.ledger
        if not led:
            return 0
        low = self._pruned()
        with self.lock:
            held = sorted((s, c) for s, c in self.certs.items() if s > low)
        if not held:
            return 0
        have = {}
        with led.lock:
            for q in led.redeemed.values():
                if reward.is_rule(q):
                    have.setdefault((q.get("chip") or {}).get("round"), []).append(q)
        total, rounds_healed = 0, []
        for s, cert in held:
            try:
                want = self._derive(cert["round"])
            except Exception:   # noqa: BLE001 - a malformed archive line is skipped, never a crash
                continue
            ids = {_rid(q) for q in want}
            mine = {_rid(q) for q in have.get(s, [])}
            # complete, or the ledger holds another body of this round: a number the body does not reach, or the same
            # number with another payee or amount (the numbers of two bodies coincide; task dc24, E)
            if ids <= mine or self._other_body(s, have.get(s, []), want):
                continue
            try:
                new = led.record_rule([q for q in want if _rid(q) not in mine])
            except Exception as ex:   # noqa: BLE001 - the ledger refuses (cap, checkpoint): logged, never a crash
                self.k.event("error", f"round {s}: the rule receipts of its certificate could not be minted again: {ex}")
                continue
            if not new:
                continue
            total += len(new)
            rounds_healed.append(s)
            got = sum(q["amount"] for q in new if q["to"] == self.k.account.id)
            if got:
                with self.lock:
                    self.paid_out[s] = self.paid_out.get(s, 0) + got
                self._paid_add(new)
        if total:
            self.k.save_ledger()
            self.save()
            span = f"{rounds_healed[0]}" if len(rounds_healed) == 1 else f"{rounds_healed[0]}-{rounds_healed[-1]}"
            self.k.event("round", f"Rounds {span}: {total} rule receipt(s) of their certificates were missing in the ledger "
                                  f"(lost at a crash), minted again", round=rounds_healed[-1], rounds=len(rounds_healed),
                         receipts=total, how="healed")
        return total

    def _archive(self, cert) -> bool:
        """One line of rounds_certs.jsonl, the only copy of the certificate on disk (task b2dd). False when the disk refused
        it: the round stays in `unarchived` and `save` keeps its certificate in rounds.json until a later line works."""
        try:
            s = int(cert["round"]["round"])
        except (KeyError, TypeError, ValueError):
            s = None
        try:
            with open(self.cert_path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"network": self.network, "cert": cert}, separators=(",", ":")) + "\n")
        except OSError:
            if s is not None:
                with self.lock:
                    self.unarchived.add(s)
            return False
        if s is not None:
            with self.lock:
                self.unarchived.discard(s)
        return True

    def save(self):
        """The state as one string under the round lock, the file written after it under its own write lock (task a316).

        Before, `json.dump` streamed 7 MB through the pure-Python encoder in small pieces WHILE the round lock was held; on the
        owner's PC on 30.12.2026 that write stood for over an hour (py-spy: `_online_tick > propose > save > dump`, 115
        threads, 14 of them in `status`/`equivocations` waiting for the lock), the API went silent and the watchdog started
        45 copies of the node. `json.dumps` encodes in C in one go; writers keep their order through a sequence number, so an
        older state never overwrites a newer one (two writers of one .tmp gave «WinError 32» in the lab before).

        Lean since task b2dd: the certificates live in the archive rounds_certs.jsonl (`_archive`, one append per
        certificate, `_load_certs` reads them back), so rounds.json carries only the ones whose archive write failed;
        the votes of a certified round are never used again (`_due_here` refuses the round, `lock_of` is asked for open
        rounds only), so only the votes of rounds without a certificate are written. Measured on the owner's PC with
        0.154: 8.9 MB a save, about eight saves a minute, 2.8 GB written in 101 minutes (about 40 GB a day, 1.6 MB/min
        on the quiet laptop and entry point); the same state (round 315, 54 open rounds) is 2.2 MB now, 25 %."""
        with self.lock:
            low = self.now() - KEEP_ROUNDS
            d = {"network": self.network, "settled": self.settled,
                 "nonces": {str(r): n for r, n in self.nonces.items() if r >= low},
                 "tickets": {str(r): t for r, t in self.tickets.items() if r >= low},
                 "paid_out": {str(r): a for r, a in self.paid_out.items() if r >= low},
                 "paid_out_roles": {str(r): dict(m) for r, m in self.paid_out_roles.items() if r >= low},
                 "paid_roles": dict(self.paid_roles), "paid_total": self.paid_total,
                 "paid_fee_roles": dict(self.paid_fee_roles), "paid_out_fee": {str(r): dict(m) for r, m in self.paid_out_fee.items() if r >= low},
                 "paid_fee_days": {k: dict(v) for k, v in self.paid_fee_days.items() if k >= self._day(time.time() - PAID_DAYS_KEEP * 86400)},
                 "paid_days": {k: dict(v) for k, v in self.paid_days.items() if k >= self._day(time.time() - PAID_DAYS_KEEP * 86400)},
                 "heard": {rid: r for rid, r in self.heard.items() if r >= low},
                 "open": {str(r): b for r, b in self.open.items() if r >= low},
                 "votes": {str(r): v for r, v in self.votes.items() if r >= low and r not in self.certs},
                 "certs": {str(r): c for r, c in self.certs.items() if r >= low and r in self.unarchived},   # the rest: rounds_certs.jsonl
                 "msgs": self._history(low),
                 "cheard": {f"{r}:{a}": h for (r, a), h in self.beacon.heard.items() if r >= low and h is not None}}
            text = json.dumps(d)
            self._save_seq += 1
            seq = self._save_seq
        with self._save_write:   # never taken while waiting for self.lock: a caller that holds self.lock may enter here
            if seq <= self._saved_seq:
                return   # a newer state is already on disk
            tmp = self.path + ".tmp"
            for attempt in range(5):
                try:
                    with open(tmp, "w", encoding="utf-8") as f:
                        f.write(text)
                    os.replace(tmp, self.path)
                    self._saved_seq = seq
                    return
                except OSError:
                    if attempt == 4:
                        raise
                    time.sleep(0.05)

    def _pruned(self) -> int:
        led = self.k.ledger
        try:
            return led.rule_pruned_round() if led else -1
        except Exception:   # noqa: BLE001 - a half-built ledger (tests, start) keeps everything
            return -1

    def _history(self, low):
        out = []
        for r in sorted(x for x in self.msgs if x >= low):
            for acc in sorted(self.msgs[r]):
                out += [m for m in (self.msgs[r][acc].get("c"), self.msgs[r][acc].get("v")) if m]
        return out

    # ---------- time ----------
    def now(self, t=None) -> int:
        return reward.round_of(time.time() if t is None else t, self.start, self.round_s)

    def round_start(self, r) -> int:
        return reward.round_start(r, self.start, self.round_s)

    def epoch(self, s) -> int:
        """The epoch whose confirmers and stakers belong to round s."""
        return notary.epoch_of(self.round_start(s))

    def done(self) -> int:
        """The last round MINTED here with every round before it minted too (`settled` counts rounds that are open for
        their certificate as attempted): what a comparison across nodes may use."""
        with self.lock:
            return min(self.open) - 1 if self.open else self.settled

    # ---------- beacon ----------
    def _take(self, m, current, history=False, heard=None) -> bool:
        """A beacon message. A commitment is noted with the round in which it arrived HERE (`heard`: the round `current`
        of a live message, now() for history, own chip-signed messages and evidence; the saved round after a restart):
        only one that arrived while the round before its own ran moves the seed (lottery.Beacon, task 96c3)."""
        if not isinstance(m, dict) or type(m.get("round")) is not int:
            return False
        r = m["round"]
        if r > self.now() + FUTURE_ROUNDS:
            return False   # security audit 6373: a commitment is for r+1 at most; far rounds filled memory and rounds.json
        with self.lock:
            kind0 = "c" if "c" in m else "v"
            held0 = self.msgs.get(r, {}).get(m.get("node"), {}).get(kind0)
            if held0 is not None and held0 == m:
                return False   # the same message again (gossip from every neighbour): no second signature check (audit 6373)
            if "c" in m:
                if (current is not None and not history and r == current and heard is None and self.in_grace(current)
                        and not self.beacon.reveals.get(current)):
                    # (audit 6373: once any reveal of the round is here, a late commitment could have been ground on it)
                    # task dc24 (H): a live commitment for the round that just began, in the first `grace` seconds of it:
                    # sent in r-1 and delayed at the boundary; counts as heard in r-1 here (the module text, COMMIT_GRACE_S)
                    current = heard = r - 1
                if heard is None:
                    heard = current if current is not None and not history else self.now()
                ok = self.beacon.take_commit(m, None if history else current, heard)
                kind = "c"
            else:
                ok = self.beacon.take_reveal(m, None if history else current)
                kind = "v"
                if not ok and m.get("node") not in self.beacon.commits.get(r, {}) and len(self.orphans) < 4096:
                    self.orphans.append((m, current, history))   # the commitment may still be on its way
            if not ok:
                return False
            if kind == "c" and self.orphans:   # reveals that came before their commitment
                wait, self.orphans = self.orphans, []
                for o in wait:
                    if o[0].get("node") == m["node"] and o[0].get("round") == r:
                        self._take(*o)
                    else:
                        self.orphans.append(o)
            slot = self.msgs.setdefault(r, {}).setdefault(m["node"], {})
            held = slot.get(kind)
            if held is not None and not self._chip_copy_better(m, held):
                return False
            slot[kind] = m
            self.chip_ok.pop((r, m["node"]), None)
            return True

    def _chip_copy_better(self, m, held) -> bool:
        """Security audit 6373 (26.12.2026): the chip signature is a loose field «chip» (the account key signs the message
        without it) and the first copy of a message stayed for good, so a neighbour that stripped or spoiled «chip» took
        a phone's place in every node its copy reached first (different closing lists, no certificate). A copy with the
        SAME account signature whose chip signature verifies replaces a held copy whose does not; nothing else changes."""
        try:
            key = self.chip_key_of(m["node"])
            if not key or held.get("sig") != m.get("sig") or not isinstance(m.get("chip"), str):
                return False
            text = lottery.commit_text(m) if "c" in m else lottery.reveal_text(m)
            if isinstance(held.get("chip"), str) and attest.verify_chip(key, text, held["chip"]):
                return False
            return attest.verify_chip(key, text, m["chip"])
        except (KeyError, TypeError, ValueError):
            return False

    def in_grace(self, current) -> bool:
        """Round `current` began less than `grace` seconds ago on this node's wall clock (task dc24, COMMIT_GRACE_S)."""
        try:
            return 0 <= self.wall() - self.round_start(current) < self.grace
        except (TypeError, ValueError):
            return False

    def equivocations(self) -> list:
        """Evidence this node holds, visible in /api/status and nothing more (task dc24; what follows from it is the
        owner's rule question, docs/REWARD.md §24 item 2): accounts that made two DIFFERENT commitments for one round
        (`lottery.Beacon.double_commits`; the first one heard still counts, as before), and places that signed two
        different bodies of one round in one slot (`double_votes`, found when two full certificates meet in `_replace`)."""
        out = []
        with self.lock:
            for (r, a), pair in sorted(self.beacon.double_commits.items()):
                out.append({"kind": "commit", "round": r, "account": a, "c": [m.get("c") for m in pair]})
            for (s, p), pair in sorted(self.double_votes.items()):
                out.append({"kind": "vote", "round": s, "place": p, "slot": pair[0].get("rid"),
                            "accounts": sorted({v.get("notary") for v in pair}), "digests": [v.get("commitment") for v in pair]})
        return out

    def _seed_chip(self) -> bool:
        """Seed from chip places only («seed:chip» in the genesis name, docs/REWARD.md §20, task 5194)."""
        return fairnet.seed_chip(getattr(self.k.ledger, "g", None))

    def _commit_node(self) -> bool:
        """My commitments bind my account, c = H(network, node, r, nonce) («commit:node» in the genesis name, task 3812,
        docs/REWARD.md §32); the beacon verifies the reveals of everybody in the same form (`Rounds.__init__`)."""
        return fairnet.commit_node(getattr(self.k.ledger, "g", None))

    def _placed(self, r, account) -> bool:
        """`account` holds a verified place and its beacon messages of round r carry the chip's signature where one is due."""
        return bool(self.place_of(account)) and self._chip_signed(r, account)

    def seed_inputs(self, r) -> dict:
        """{account: reveal} that make seed_r here: the timely reveals (task 96c3); in a «seed:chip» network only those of
        accounts with a verified chip place (one chip = one nonce = at most one bit of influence; free keys reveal like
        everybody and move nothing, task 5194)."""
        with self.lock:
            revs = self.beacon.timely(r)
            if not self._seed_chip():
                return revs
            return {a: m for a, m in revs.items() if self._placed(r, a)}

    def seed(self, r) -> bytes:
        """seed_r of the settlement: H(seed_0, r, the reveals of round r), NOT chained over all rounds before (task 06ed:
        in the lab one reveal that missed one node split that node off for every later round; the bias is the same
        one bit per withheld reveal as with the chain). Only reveals whose commitment arrived here in time (task 96c3),
        and in a «seed:chip» network only those of verified chip places (task 5194)."""
        with self.lock:
            return lottery.seed(lottery.genesis_seed(self.network), r, list(self.seed_inputs(r).values()))

    def _chip_signed(self, r, account) -> bool:
        """Both beacon messages of `account` for round r carry its chip key's signature (phones with an attested place);
        True for accounts that need none (TPM, lab, no place)."""
        key = self.chip_key_of(account)
        if not key:
            return True
        with self.lock:
            hit = self.chip_ok.get((r, account))
            if hit is not None:
                return hit
            slot = self.msgs.get(r, {}).get(account, {})
            c, v = slot.get("c"), slot.get("v")
            ok = bool(c and v and isinstance(c.get("chip"), str) and isinstance(v.get("chip"), str)
                      and attest.verify_chip(key, lottery.commit_text(c), c["chip"])
                      and attest.verify_chip(key, lottery.reveal_text(v), v["chip"]))
            self.chip_ok[(r, account)] = ok
            if len(self.chip_ok) > 65536:
                self.chip_ok.clear()
            return ok

    def forget_chip(self, accounts) -> int:
        """The attestation record of these accounts changed (a new leaf key, node._attest_msg / take_attest): what
        `_chip_signed` decided about their beacon messages no longer holds (task dc24, G: the cache answered for the old
        key until a message of theirs arrived). Returns how many entries were dropped."""
        accounts = set(accounts or ())
        if not accounts:
            return 0
        with self.lock:
            gone = [k for k in self.chip_ok if k[1] in accounts]
            for k in gone:
                del self.chip_ok[k]
        return len(gone)

    def closing(self, r) -> list:
        """The closing list of round r-1 = the accounts that revealed for r with a commitment that arrived here in time
        (the inputs of the seed, task 96c3), minus phones whose messages lack the chip's signature (they move the seed
        like everybody, but hold no place in the round)."""
        with self.lock:
            if self._seed_chip():   # «seed:chip» (task 5194): no chip place, no seat on the closing list (as in the seed)
                return sorted(self.seed_inputs(r))
            return sorted(a for a in self.beacon.timely(r) if self._chip_signed(r, a))

    def seen(self, r) -> list:
        """Every chip-signed account with a valid reveal for round r, also one whose commitment came late here: who
        counts for the committee (a node that came late still knows every place of the round, so a forgery with few
        chips does not reach 2/3 of its committee)."""
        with self.lock:
            return sorted(a for a in self.beacon.revealed(r) if self._chip_signed(r, a))

    def on_message(self, l, header):
        if not self.on:
            return
        cur = self.now()
        hist = bool(header.get("hist"))
        new = [m for m in (header.get("list") or [])[:4096]
               if (not hist or (type(m.get("round")) is int and m["round"] > self.settled)) and self._take(m, cur, hist)]
        if new:   # history passes on too (as history): a neighbour that linked late reaches everybody behind me
            self.k._gossip(dict({"type": "beacon", "list": new}, **({"hist": True} if hist else {})), skip=l.id)

    def on_link(self, l):
        if not self.on:
            return
        with self.lock:
            cur = self.now()
            low = cur - KEEP_ROUNDS
            peer = (getattr(l, "peer", None) or {}).get("id")
            # the beacon history of KEEP_ROUNDS rounds goes ONCE per peer; a link that comes back gets the rounds since
            # the last hand-over (one round back: a message of the round that ran then may have arrived here later; the
            # quarter-round resend covers r-1..r+1 anyway, `resend`). Release watch run 4/6 (tasks 3ca1/9c92, 29.12.2026):
            # the phone on mobile data fell off the entry point every few minutes and every reconnect moved 2.4 MB per
            # direction, 75-85 % of it this history (288 rounds to every new link); the burst choked the slow link
            # (EAGAIN), the node dropped it, and the next handshake started the next burst. Nothing is lost: what
            # arrives here after the hand-over travels live (on_message passes new messages to every link).
            had = self.sent_hist.get(peer) if peer else None
            hist = self._history(low if had is None else max(low, had - 1))
            # every certificate a checkpoint does not cover, but each only once per peer: a late node mints the whole
            # history from them, a link that comes back gets only the new ones
            since = max(self._pruned(), self.sent_certs.get(peer, -1)) if peer else self._pruned()
            certs = [c for s, c in sorted(self.certs.items()) if s > since]
            pruned = self._pruned()
            heal = bool(peer) and peer not in self.sent_heal and pruned >= 0
        for i in range(0, len(hist), 512):
            chunk = hist[i:i + 512]
            try:
                l.send({"type": "beacon", "hist": True, "list": chunk})
            except OSError:
                return   # the link died: the rounds not handed over go with the next link of this peer (noted below)
            if peer:   # noted after every chunk; the chunk's last round may be cut in two, so it is handed over again
                with self.lock:
                    last = max((int(m["round"]) for m in chunk if type(m.get("round")) is int), default=cur)
                    self.sent_hist[peer] = max(self.sent_hist.get(peer, -1), min(last - 1, cur))
        if peer:   # the whole history went over: the next link of this peer starts at the round that runs now
            with self.lock:
                self.sent_hist[peer] = max(self.sent_hist.get(peer, -1), cur)
        for c in certs:   # the certified rounds: a neighbour that was away mints them from the certificates
            try:
                l.send({"type": "round", "cert": c})
            except OSError:
                return   # the link died: what was not handed over goes with the next link of this peer
            if peer:   # noted only AFTER the send (release watch run 5, task 0251: before, a link that died in the middle of
                with self.lock:   # this loop left the peer without the rest for good, and the rounds showed «dead» there)
                    self.sent_certs[peer] = max(self.sent_certs.get(peer, -1), int(c["round"]["round"]))
        if heal:
            # the certificates of the last HEAL_BACK rounds a checkpoint of mine covers, once per peer and run: a peer
            # that was cut off and certified a round alone holds a WEAKER certificate of it (one place, `_replace`) while
            # mine, under the checkpoint, was never handed over again; it cannot ask for it either (it has no gap). The
            # fork choice at the peer ranks the two as ever (more places, then the smaller digest); a round it also
            # covers by its own checkpoint is refused there at once, one it holds in the same version costs nothing.
            for c in self.archived(pruned - HEAL_BACK, (), HEAL_BACK + 1):
                if int(c["round"]["round"]) > pruned:
                    break
                try:
                    l.send({"type": "round", "cert": c})
                except OSError:
                    return   # the link died: the next link of this peer starts the hand-over again
            with self.lock:
                self.sent_heal.add(peer)

    def relaying(self) -> bool:
        return bool(self.k.ledger) and not self.k.cfg.get("pause_relay")

    def _publish(self, r):
        """During round r: my commitment for r+1 and the reveal for r (only with a commitment of mine for r). A phone with
        an attested place does not send before its chip signed the same texts (chip_texts / chip_signed)."""
        acc, out, want = self.k.account, [], []
        chip = self.chip_key_of(acc.id)
        with self.lock:
            if (r + 1) not in self.nonces:
                self.nonces[r + 1] = secrets.token_hex(32)
                self.save()   # the nonce is on disk before anybody sees its commitment
            mine = self.msgs.get(r + 1, {}).get(acc.id, {})
            if not mine.get("c"):
                m = lottery.commit(acc, self.network, r + 1, bytes.fromhex(self.nonces[r + 1]), bind=self._commit_node())
                if chip:
                    want.append(("c", r + 1, m, lottery.commit_text(m)))
                elif self._take(m, r):
                    out.append(m)
            # the reveal waits REVEAL_DELAY_S (2 x the grace) into the round (task dc24, H): a commitment that arrives in
            # the grace window never saw an honest reveal of this node first
            if r in self.nonces and self.msgs.get(r, {}).get(acc.id, {}).get("c") \
                    and not self.msgs[r][acc.id].get("v") and self.wall() - self.round_start(r) >= 2 * self.grace:
                m = lottery.reveal(acc, self.network, r, bytes.fromhex(self.nonces[r]))
                if chip:
                    want.append(("v", r, m, lottery.reveal_text(m)))
                elif self._take(m, r):
                    out.append(m)
            for kind, rr, m, text in want:
                wid = hashlib.sha256(text).hexdigest()[:16]
                if wid not in self.want_chip:
                    self.want_chip[wid] = {"kind": kind, "round": rr, "m": m, "text": text}
            # a round that passed unsigned; a commitment as soon as its own round began (it would be late, task 96c3)
            for wid in [w for w, x in self.want_chip.items() if x["round"] < r or (x["kind"] == "c" and x["round"] <= r)]:
                del self.want_chip[wid]
        if out:
            self.k._gossip({"type": "beacon", "list": out})
        return out

    def chip_texts(self) -> list:
        """What the phone's chip key has to sign right now: [{id, kind, round, text (hex)}] (GET /api/place/sign)."""
        with self.lock:
            return [{"id": wid, "kind": x["kind"], "round": x["round"], "text": x["text"].hex()}
                    for wid, x in sorted(self.want_chip.items(), key=lambda kv: (kv[1]["round"], kv[1]["kind"]))]

    def chip_signed(self, sigs) -> int:
        """The app's signatures [{id, sig (base64 DER)}]: checked against my chip key, attached, the messages go out.
        Returns how many went out."""
        key = self.chip_key_of(self.k.account.id)
        out = []
        with self.lock:
            for s in sigs or ():
                if not (isinstance(s, dict) and isinstance(s.get("id"), str) and isinstance(s.get("sig"), str)):
                    continue
                x = self.want_chip.get(s["id"])
                if not x or not key or not attest.verify_chip(key, x["text"], s["sig"]):
                    continue
                m = dict(x["m"], chip=s["sig"])
                del self.want_chip[s["id"]]
                # my own message: made in its round, no time check; a commitment counts as heard in the round it was
                # made for (_publish drops one the chip did not sign before its round began)
                if self._take(m, None, history=True, heard=x["round"] - 1 if x["kind"] == "c" else None):
                    out.append(m)
        if out:
            self.k._gossip({"type": "beacon", "list": out})
        return len(out)

    def _resend(self, r):
        """Every quarter round, ALL commitments for r+1 and reveals for r and r-1 this node holds (also a node that does
        not relay): a forward that a busy link dropped (node._gossip does not wait) is otherwise never sent again, and a
        leaf behind that link settles without that relay (lab run 4: Phone A and Phone F split off; 16.12. devices: the
        Phone B missed one reveal of round 2 and settled round 1 with three places instead of four)."""
        if time.time() - self._resent < self.round_s / 4:
            return
        with self.lock:
            out = [x for x in ([v.get("c") for v in self.msgs.get(r + 1, {}).values()]
                               + [v.get("v") for v in self.msgs.get(r, {}).values()]) if x]
            # the reveals of r-1 go as HISTORY (task dc24, F): a live reveal counts only in its own round
            # (lottery.Beacon.take_reveal), so as live messages they were refused everywhere and the resend was dead code.
            # They are the closing list of round r-2, settled 30 s into this round: a leaf that missed one still gets it.
            old = [x for x in (v.get("v") for v in self.msgs.get(r - 1, {}).values()) if x]
        self._resent = time.time()
        if out:
            self.k._gossip({"type": "beacon", "list": out})
        if old:
            self.k._gossip({"type": "beacon", "hist": True, "list": old})

    # ---------- wage ticket ----------
    def ticket_amount(self) -> int:
        """The node's own wage ticket per round (setting `wage_ticket`, units). Default 0 = OFF since 0.89 (the owner
        21.12.2026 22:41): taking part in the control channel is the lot (lottery.PLACE_LOT), and the data of a ticket do
        not ride over the drawn relays yet (stage E2); the ticket stays an owner's choice, never a condition to earn."""
        v = self.k.cfg.get("wage_ticket", 0)
        return int(v) if isinstance(v, (int, float)) and v >= lottery.MIN_LOT else 0

    def _buy_ticket(self, r):
        amount = self.ticket_amount()
        if not amount or r in self.tickets or time.time() - self.round_start(r) < self.ticket_at:
            return None
        led = self.k.ledger
        if led.available() < amount:
            return None
        q = led.pay(reward.RULE_ACCOUNT, amount, reference=lottery.route_reference(r))
        with self.lock:
            self.tickets[r] = _rid(q)
            self.heard[_rid(q)] = r
        self.k.save_ledger()
        self.save()
        self.k._spread([q])
        self.k.event("wage_ticket", f"Wage ticket for round {r}: {units.fmt(amount)} BYTE into the relay pot, "
                                    "three relays are drawn after the round", amount=amount, round=r)
        return q

    def note_heard(self, entries) -> int:
        """Wage tickets that are IN this ledger now and were not noted yet: they were heard in the current round (audit
        K1). Called with every batch the ledger absorbed (gossip, certificates, own state). Returns how many were new."""
        if not self.on or not self.k.ledger:
            return 0
        r, new = self.now(), 0
        red = self.k.ledger.redeemed
        got = []
        with self.lock:
            for q in entries or ():
                if is_relay_receipt(q):
                    # task 93e2: the traffic of a body is checked symmetrically in the first lap against what this node
                    # heard in time; no event and no save per receipt (many, and a lost note only makes a check lenient)
                    rid = _rid(q)
                    if rid not in self.heard and rid in red:
                        self.heard[rid] = r
                    continue
                if is_wage_ticket(q):
                    rid = _rid(q)
                    if rid not in self.heard and rid in red:
                        self.heard[rid] = r
                        new += 1
                        got.append(f"{q['from'][:8]}:{q['counter']}/{lottery.parse_route_reference(q['reference'])}")
        if new:
            self.save()
            self.k.event("ticket", f"wage ticket(s) heard in round {r}: {' '.join(got)}", round=r, tickets=got)
        return new

    def in_time(self, s):
        """in_time(receipt) for round s: the ticket entered this ledger during round s at the latest."""
        heard = self.heard
        return lambda q: heard.get(_rid(q), LATE) <= s

    def park(self, entries):
        """Wage tickets from gossip that this ledger could not take yet (the payer's money came by a receipt that has not
        arrived here): kept and offered to the ledger again before the round is settled, so that every node settles
        the same tickets once the money has arrived everywhere. Tickets that ARE in the ledger are noted as heard now."""
        if not self.on or not self.k.ledger:
            return
        self.note_heard(entries)
        for q in entries or ():
            if is_wage_ticket(q) and _rid(q) not in self.k.ledger.redeemed:
                with self.lock:
                    if len(self.parked) < 4096 and _rid(q) not in self.parked:
                        self.parked[_rid(q)] = q
                        self.k.event("ticket", f"wage ticket {q['from'][:8]}:{q['counter']} for round "
                                               f"{lottery.parse_route_reference(q['reference'])} parked: its money is not here yet")

    def _unpark(self):
        with self.lock:
            wait = list(self.parked.values())
        if not wait:
            return
        self.k.ledger.absorb_list(wait)
        self.note_heard(wait)
        red = self.k.ledger.redeemed
        taken = [q for q in wait if _rid(q) in red and red[_rid(q)].get("sig") == q.get("sig")]
        with self.lock:
            for rid in [rid for rid in self.parked if rid in red]:
                del self.parked[rid]
            low = self.settled
            for rid in [rid for rid, q in self.parked.items() if (lottery.parse_route_reference(q["reference"]) or 0) <= low]:
                del self.parked[rid]
        if taken:   # a ticket that waited here for its money goes on to the neighbours NOW: with the in-time rule (audit
            # K1) the next hop must hold it in the same round too (lab 16.12.: tickets of leaf nodes reached the far side
            # only with the 20-s head sync and missed their round there)
            self.k._spread(taken)

    # ---------- the body of a round: everything the derivation needs ----------
    def _place_lot(self) -> bool:
        """Place lot (task a2db, docs/REWARD.md §18): only in a network whose genesis name carries «lot:place»."""
        return fairnet.place_lot(getattr(self.k.ledger, "g", None))

    def _pay_traffic(self) -> bool:
        """The relay pot follows the receipted traffic («pay:traffic» in the genesis name, docs/REWARD.md §32, task b4d1)."""
        return fairnet.pay_traffic(getattr(self.k.ledger, "g", None))

    def _fees_work(self) -> bool:
        """The fees are paid by work, apart from the issuance («fees:work» in the genesis name, docs/REWARD.md §36)."""
        return fairnet.fees_work(getattr(self.k.ledger, "g", None))

    def _committee_body(self) -> bool:
        """The committee of a round certificate is the set of places the BODY names («committee:body» in the genesis name,
        docs/REWARD.md §40, task 0d72); without the tag the places this node saw count (0.74-0.179)."""
        return fairnet.committee_body(getattr(self.k.ledger, "g", None))

    def committee_accounts(self, s) -> list:
        """Every chip-signed account this node saw revealing in rounds s-1, s and s+1 (PLACE_WINDOW): with «committee:body»
        the proposer names their places in the body, and a voter refuses a body that leaves one of them out."""
        accounts = set()
        with self.lock:
            for r in range(s + 2 - PLACE_WINDOW, s + 2):
                accounts |= set(self.seen(r))
        return sorted(accounts)

    def known_places(self, s, relays=()) -> dict:
        """{account: place} of the closing list and of every account seen revealing in the window, as far as this node
        knows their places (the body of «committee:body» names exactly this set from the proposer's view)."""
        out = {}
        for a in sorted(set(relays) | set(self.committee_accounts(s))):
            try:
                p = self.place_of(a)
            except Exception:   # noqa: BLE001 - a broken binding never breaks a body
                p = None
            if p:
                out[a] = p
        return out

    def places_mismatch(self, s, body) -> str:
        """«committee:body»: why the body's `places` do not verify here, or ''. Every account named must be known here with
        the same place (an unknown one: the ask's attestation records bring it, else no vote); every account of the
        closing list must be named; and no chip place this node saw revealing in the window may be left out (a voter
        never endorses a body that drops a place it knows: that is what keeps an island's body from honest votes)."""
        bp = body.get("places") or {}
        if not isinstance(bp, dict) or not bp:
            return "places"
        for a, p in bp.items():
            if not isinstance(a, str) or not isinstance(p, str) or not p:
                return "places"
            known = self.place_of(a)
            if known is None:
                return "a place unknown here"
            if known != p:
                return "places"
        if any(a not in bp for a in body.get("relays") or ()):
            return "places"
        if any(a not in bp for a in self.known_places(s, body.get("relays") or ())):
            return "a chip place seen here is left out"
        return ""

    def missing_places(self, s, body_places) -> list:
        """The chip places (distinct) this node saw revealing in the window that `body_places` leaves out."""
        named = set((body_places or {}).values())
        return sorted({p for p in self.known_places(s).values() if p not in named})

    def _whole(self) -> bool:
        """The network pays out the whole round («payout:whole» in the genesis name, docs/REWARD.md §17); with it the
        name fees of the older record form join the reward too (names.pot_fees older=True, task 6042)."""
        return fairnet.payout_whole(getattr(self.k.ledger, "g", None))

    def body(self, s) -> dict:
        """The inputs of round s as this node sees them now: seed_{s+1}, the closing list (chip-signed phones, TPM, lab),
        the places of the listed accounts, the wage tickets heard in time, the stakers of the epoch, the fees. The
        confirmers vote on its digest; lottery.derive mints from it."""
        led = self.k.ledger
        with self.lock:
            seed_close = self.seed(s + 1)
            relays = self.closing(s + 1)
            revealers = sorted(self.seed_inputs(s + 1))   # whose reveals made the seed (the proposer's view)
        stakes = led.reward_stakes(self.epoch(s))
        try:   # fees certified in the epoch before the one this round opens, paid out with this round (owner 16.12. 15:07)
            fees = self.k.names.pot_fees(s, self.start, self.round_s, older=self._whole()) if getattr(self.k, "names", None) else 0
        except Exception:   # noqa: BLE001 - fees are an addition, never a reason not to settle
            fees = 0
        receipts = [q for q in led.entries() if not reward.is_rule(q)]
        tickets = [[f, c, a] for f, c, a in lottery.ticket_tuples(receipts, s, self.in_time(s))]
        placed = {a: self.place_of(a) for a in relays}
        if self._committee_body():   # task 0d72: the body names EVERY place of its committee, not only the closing list
            placed = dict(self.known_places(s, relays), **{a: p for a, p in placed.items() if p})
        body = {"network": self.network, "round": int(s), "seed": seed_close.hex(), "relays": relays, "revealers": revealers,
                "places": {a: p for a, p in sorted(placed.items()) if p},
                "tickets": tickets, "stakes": {a: int(w) for a, w in sorted(stakes.items())}, "fees": int(fees)}
        if self._pay_traffic():   # only in a network with the tag: the digest of every older network stays what it was
            body["traffic"] = lottery.traffic_by_account(receipts, s, self.place_of)
        return body

    @staticmethod
    def digest(body: dict) -> str:
        return notary.round_commitment(body)

    def _derive(self, body) -> list:
        places_of = body.get("places") or {}
        tickets = [(t[0], int(t[1]), int(t[2])) for t in body.get("tickets") or ()]
        return lottery.derive(self.network, body["round"], bytes.fromhex(body["seed"]), list(body["relays"]), tickets,
                              place_of=places_of.get, stakes=dict(body.get("stakes") or {}), shared=True,
                              fees=int(body.get("fees") or 0),
                              whole=self._whole(), place_lot=self._place_lot(),
                              traffic={a: int(u) for a, u in (body.get("traffic") or {}).items()},
                              pay_traffic=self._pay_traffic(), fees_work=self._fees_work())

    def _mint(self, body, how: str) -> list:
        """Record the rule receipts of a body (own view in the bootstrap, or the certified body) and tell the app."""
        s = body["round"]
        led = self.k.ledger
        new = led.record_rule(self._derive(body))
        late = {}   # tickets of this round in the list that were NOT in time here (compare across nodes)
        for q in led.entries():
            if is_wage_ticket(q) and lottery.parse_route_reference(q.get("reference")) == s:
                h = self.heard.get(_rid(q), None)
                if h is None or h > s:
                    late[f"{q['from'][:8]}:{q['counter']}"] = h
        with self.lock:
            self.inputs[s] = {"seed": body["seed"][:16], "relays": [x[:8] for x in body["relays"]], "fees": body.get("fees", 0),
                              "stakes": {a[:8]: w for a, w in (body.get("stakes") or {}).items()},
                              "tickets": [f"{t[0][:8]}:{t[1]}" for t in body.get("tickets") or ()], "late": late, "how": how,
                              "parked": [f"{q['from'][:8]}:{q['counter']}:{lottery.parse_route_reference(q['reference'])}"
                                         for q in self.parked.values()]}
            while len(self.inputs) > 32:
                self.inputs.pop(min(self.inputs))
        mine = sum(q["amount"] for q in new if q["to"] == self.k.account.id)
        roles, fee_roles = {}, {}   # what the rule paid me for (relay, confirm = staking, route, start): History names it (task 27a7)
        for q in new:                # fee_roles = the part of it that came from fees (task e5bb), the rest is issuance
            if q["to"] == self.k.account.id:
                role = str((q.get("chip") or {}).get("role") or "relay")
                roles[role] = roles.get(role, 0) + q["amount"]
                if reward.fee_part(q):
                    fee_roles[role] = fee_roles.get(role, 0) + reward.fee_part(q)
        with self.lock:
            if how != "certified" or s <= self.settled + 1:   # a certificate that runs ahead does not skip my own
                self.settled = max(self.settled, s)             # settlement (and vote) of the rounds before it
            self.open.pop(s, None)
            if mine:
                self.paid_out[s] = mine
        self._paid_add(new)
        if new:
            self.k.save_ledger()
        self.save()
        total = sum(q["amount"] for q in new)
        digest = self.digest(body)   # what the confirmers voted on: two nodes on one chain show the same digest for the round
        fee_from = self._fee_from(s, int(body.get("fees") or 0))
        self.k.event("round", f"Round {s} settled ({how}): {len(body['relays'])} relay(s) on the closing list, {len(new)} reward "
                              f"receipt(s), {units.fmt(total)} BYTE paid by the rule" + (f", {units.fmt(mine)} BYTE to me" if mine else "")
                              + f" · digest {digest[:12]}",
                     round=s, receipts=len(new), amount=mine, amount_text=str(mine), relays=len(body["relays"]),
                     roles={k: str(v) for k, v in roles.items()}, fee_roles={k: str(v) for k, v in fee_roles.items()},
                     issuance=str(reward.reward(s)), fees=str(int(body.get("fees") or 0)), how=how, digest=digest,
                     **({"fee_from": fee_from} if fee_from else {}))
        return new

    def _fee_from(self, s, fees: int) -> dict:
        """Where the fee pot of round s came from, for the Explorer (task a9ed): name claims and renewals this node knows
        (names.Names.pot_sources), up to 5 names, and `other` = what the certified pot holds beyond them. {} without fees."""
        if fees <= 0:
            return {}
        try:
            src = self.k.names.pot_sources(s, self.start, self.round_s, older=self._whole()) if getattr(self.k, "names", None) else []
        except Exception:   # noqa: BLE001 - a display detail, never a reason not to settle
            src = []
        known = sum(f["amount"] for f in src)
        return {"claims": sum(1 for f in src if f["op"] == "claim"), "renewals": sum(1 for f in src if f["op"] == "renew"),
                "names": [{"name": f["name"], "op": f["op"], "amount": str(f["amount"])} for f in src[:5]],
                "other": str(max(0, fees - known))}

    # ---------- settlement ----------
    def settle_due(self, now=None) -> list:
        """Every round s with s+2 running for `delay` seconds, oldest first; returns the new rule receipts."""
        t = time.time() if now is None else now
        cur = self.now(t)
        if cur < 2:
            return []
        last = cur - 2 if t - self.round_start(cur) >= self.delay else cur - 3
        first = max(self.settled + 1, last - SETTLE_BACK + 1, 0)
        out, empty = [], []
        for s in range(first, last + 1):
            out += self.settle(s, empty)
        if len(empty) == 1:
            self.k.event("round", f"Round {empty[0]}: no chip place and no stake took part, nothing to mint",
                         round=empty[0], how="empty")
        elif empty:   # one line for a run of empty rounds: a node coming back settles up to SETTLE_BACK of them, one
            # event each pushed every other event out of the last 200 (History, tests; task 6246)
            self.k.event("round", f"Rounds {empty[0]}-{empty[-1]} ({len(empty)}): no chip place and no stake took part, "
                                  f"nothing to mint", round=empty[-1], first=empty[0], rounds=len(empty), how="empty")
        return out

    def settle(self, s, empty=None) -> list:
        """Settle round s: open the round for the chip places' certificate (the node proposes my body in my slot and
        collects prevotes and votes, see Node._round_round and `propose`). Returns the new rule receipts (none)."""
        led = self.k.ledger
        self._unpark()
        with self.lock:
            if s in self.certs or (s <= self.settled and s not in self.open):
                return []
            if s in self.open:
                return []   # waiting for the certificate; the node keeps asking
        if s <= self._pruned():   # a checkpoint covers it: no certificate for it is taken here any more (take_round_cert), so
            with self.lock:       # it must not wait for one (task 9c9d: the Phone A phone proposed rounds 37-40 for 194 laps)
                self.settled = max(self.settled, s)
            self.save()
            return []
        body = self.body(s)
        com = self.round_committee(s, body)
        if not com.active:
            # no chip place took part and none is remembered: nobody may be paid for this round and nobody can certify it
            # here (the stakers never do since task 0242). Nothing is minted from an own view any more (task da90: that
            # split the ledger of generalprobe 4); a certificate that comes later (a place I did not see) still mints
            # the round here.
            with self.lock:
                self.settled = max(self.settled, s)
            self.save()
            if empty is not None:
                empty.append(s)   # settle_due writes one event for the whole run
            else:
                self.k.event("round", f"Round {s}: no chip place and no stake took part, nothing to mint", round=s, how="empty")
            return []
        with self.lock:
            if s in self.certs:   # a certificate minted the round while I derived my body
                return []
            self.open[s] = body
            self.settled = max(self.settled, s)
        self.save()
        who = "chip places" if isinstance(com, PlaceCommittee) else "stakers"
        self.k.event("round", f"Round {s}: waiting for the {who}' certificate of its inputs "
                              f"({len(body['relays'])} on the closing list, {len(body['tickets'])} ticket(s))", round=s, how="open")
        if getattr(com, "lone", False):   # task 0242: one place known (mine): nothing is certified alone, the round waits
            self.k.event("round", f"Round {s}: only {com.total} chip place known here, fewer than {MIN_PLACES}: nothing is "
                                  f"certified alone, waiting for a link to the network", round=s, how="lone", places=com.total)
        return []

    # ---------- which open rounds the node works on (task 9c9d, liveness) ----------
    def drop_dead(self) -> list:
        """Open rounds that can never be certified here any more leave `open`: rounds a checkpoint covers (s at or below
        `_pruned`: take_round_cert refuses every certificate for them) and rounds whose beacon messages are gone
        (older than KEEP_ROUNDS: no body of them can be derived or checked; a sealed certificate from elsewhere still
        mints such a round, `take_round_cert` needs no open entry). Returns the rounds dropped, one History line for
        the run. Found 24.12.2026 (task 9c9d): the Phone A phone proposed rounds 37-40 every quarter round for 194 laps
        (1 of 3 places), rounds long inside its own checkpoint, and worked on nothing else (see `to_ask`)."""
        pruned = self._pruned()
        low = self.now() - KEEP_ROUNDS
        with self.lock:
            dead = sorted(s for s in self.open if s <= pruned or s < low)
            for s in dead:
                self.open.pop(s, None)
                self.asked.pop(s, None)
                self.asked_slot.pop(s, None)
        if dead:
            self.save()
            what = f"Round {dead[0]}" if len(dead) == 1 else f"Rounds {dead[0]}-{dead[-1]} ({len(dead)})"
            self.k.event("round", f"{what}: never certified, nothing minted; a checkpoint covers it now" if dead[-1] <= pruned
                         else f"{what}: never certified, nothing minted; its messages are gone", round=dead[-1], first=dead[0],
                         rounds=len(dead), how="dead")
        return dead

    def to_ask(self, t=None) -> list:
        """The open rounds the node works on now (Node._round_round): [(round, my slot or None)], NEWEST FIRST, at most
        ASK_MAX. A round is due when my proposer slot of the current lap has begun and I did not ask in it yet (task
        1999), else when a quarter round passed since my last ask; a round open for STUCK_LAPS laps or more (its places
        disagree for good: each misses a commitment the other heard in time) is asked once per round. Before task 9c9d
        the node took the four OLDEST open rounds: on 24.12.2026 the PC's rounds 127-130 (the Phone A phone refused their
        bodies, the PC its) blocked rounds 131-232 for 17 hours, the whole network minted nothing (relay and stake part),
        and the phone, stuck on 37-40, never proposed a round of its own view either."""
        t = time.time() if t is None else t
        out = []
        for s in sorted(self.open, reverse=True):
            slot = self.my_slot(s)
            fresh = slot is not None and self.asked_slot.get(s) != slot
            every = self.round_s if self.lap(s) >= STUCK_LAPS else self.round_s / 4
            if fresh or t - self.asked.get(s, 0) >= every:
                out.append((s, slot))
                if len(out) >= ASK_MAX:
                    break
        return out

    # ---------- the proposer of a slot (audit K4, liveness) ----------
    def due_at(self, s) -> float:
        """When round s is settled here: round s+2 running for `delay`."""
        return self.round_start(s + 2) + self.delay

    def round_committee(self, s, body=None) -> notary.Committee:
        """Who certifies round s (task da90): its chip places, one chip = one vote (PlaceCommittee): the places of the
        body's closing list and of every account this node saw revealing in rounds s-1, s and s+1. The same rule from
        round 0 on, with or without stake, nobody is special. Fewer than MIN_PLACES distinct places around the round:
        the places this node REMEMBERS from the last day join the committee (task fed9, 0242), so a node that lost its
        links a moment ago, or one that never had any, is never alone in its own committee; and when even those are
        fewer than MIN_PLACES the committee is `lone` (PlaceCommittee: threshold MIN_PLACES, nothing certifies here
        until a link brings the places). The stakers' fallback of audit K4 is gone (task 0242): a round without chip
        places is minted by nobody. Phone A, alone for a few hours on 25.12.2026 with its own app in the background,
        minted every round through the stakers' committee, in which it held 96 % in its own view (48 EB a round to
        itself, frozen by its lone checkpoint); the phone of 31.12.2026 that had never linked to anybody did the same
        after a restart with no place in memory. Nothing is minted from an island.
        «committee:body» (task 0d72, §40): with a body, its `places` ARE the committee, the same on every node; the
        places this node saw matter only for its own vote (places_mismatch) and for the doubt delay (take_round_cert)."""
        if self._committee_body() and isinstance(body, dict) and isinstance(body.get("places"), dict):
            placed = {a: p for a, p in body["places"].items() if isinstance(a, str) and isinstance(p, str) and p}
            if placed:
                return PlaceCommittee(self.network, self.epoch(s), placed)
        accounts = set()
        if isinstance(body, dict) and isinstance(body.get("relays"), list):
            accounts |= {a for a in body["relays"] if isinstance(a, str)}
        with self.lock:
            for r in range(s + 2 - PLACE_WINDOW, s + 2):
                accounts |= set(self.seen(r))
        placed = {}
        for a in sorted(accounts):
            p = self.place_of(a)
            if p:
                placed[a] = p
        if len(set(placed.values())) < MIN_PLACES:
            for a, p in self.remembered_places(s).items():
                placed.setdefault(a, p)
        return PlaceCommittee(self.network, self.epoch(s), placed)

    def lone(self, s=None, body=None) -> bool:
        """True while this node knows fewer than MIN_PLACES distinct attested chip places for round s (the round now
        when None): the places on `body`'s closing list and every place remembered from the last day (chip-signed
        reveals of their own, rounds.remembered_places). Such a node certifies no round, gives no checkpoint vote and
        waits for a link or a resync (task 0242, docs/REWARD.md §39)."""
        s = self.now() if s is None else int(s)
        return self.round_committee(s, body).lone

    def remembered_places(self, s=None, window: int | None = None) -> dict:
        """The chip places this node saw revealing (chip-signed) in the last `window` rounds up to round s+1 (s = the round
        now when None): {account: place}. The quorum of devices a checkpoint needs (notary.CheckpointCommittee) and the
        guard of the stakers' fallback of round_committee (task fed9). From the beacon this node holds (KEEP_ROUNDS,
        two days), never from gossip about places: a place is remembered only with a reveal of its own."""
        if not self.on:
            return {}
        window = PLACE_MEMORY if window is None else window
        top = (self.now() if s is None else int(s)) + 1
        accounts = set()
        with self.lock:
            for r in range(max(0, top - int(window) + 1), top + 1):
                accounts |= set(self.seen(r))
        out = {}
        for a in sorted(accounts):
            try:
                p = self.place_of(a)
            except Exception:   # noqa: BLE001 - a broken binding never breaks the committee
                p = None
            if p:
                out[a] = p
        return out

    def _draw(self, s, account, lap=0) -> bytes:
        # drawn per PLACE (task 4de8, G3): per account, one chip with k accounts held k proposer times and proposed first
        # in nearly every round; every account of a place shares the place's time (an account without a place: its own).
        # Every lap after the first draws anew (task 1999, generalprobe 7): the same draw in every lap gave the last-drawn
        # place the shortest slot for ever (round 0: 1.00, a slot of 0 s, lap after lap). Lap 0 draws as before.
        who = self.place_of(account) or account
        tag = f"BYTE-proposer|{self.network}|{self.epoch(s)}|{s}|{who}"
        if int(lap) > 0:
            tag += f"|lap {int(lap)}"
        return hashlib.sha256(tag.encode()).digest()

    def proposers(self, s, body=None, lap=0) -> list:
        """The voters of round s in the order of their proposer times in `lap`: drawn by a hash nobody chooses."""
        com = self.round_committee(s, body if body is not None else self.open.get(s))
        return sorted(com.weights, key=lambda a: self._draw(s, a, lap))

    def proposer_at(self, s, account, lap=0) -> float:
        """From when `account` may propose round s in `lap`: due_at(s) plus the lap plus its drawn share of
        PROPOSER_SPREAD rounds. It depends on the account and its place alone (task 4de8), never on the committee a
        node sees (task da90: with places the views of the committee differ, and an order over each node's own committee
        gave two nodes the first slot, each voted for its own body, the three-views deadlock of lab run 3 again). A new
        LAP begins every PROPOSER_SPREAD rounds after the round is due (task gp7): every place gets a new slot in it, drawn
        anew, and every slot lasts at least SLOT_MIN of the lap (task 1999): the draw spreads over the first 1 - SLOT_MIN."""
        h = int.from_bytes(self._draw(s, account, lap)[:8], "big") / 2 ** 64
        return self.due_at(s) + (int(lap) + h * (1.0 - SLOT_MIN)) * self.round_s * PROPOSER_SPREAD

    def lap(self, s, t=None) -> int:
        """The current lap of round s here: 0 during the first PROPOSER_SPREAD rounds after it is due, then 1, 2, ..."""
        t = self.clock() if t is None else t
        return max(0, int((t - self.due_at(s)) // (self.round_s * PROPOSER_SPREAD)))

    def slot_key(self, s, account, lap) -> str:
        """The proposer SLOT of `account` (its place) in `lap`: «<lap>.<draw hex>», ordered by slot_order. Everybody
        derives the same key for the same place and lap; votes and prevotes name it (notary.round_rid)."""
        return f"{int(lap)}.{self._draw(s, account, lap)[:8].hex()}"

    def proposer_slot(self, s, t=None) -> int:
        """How many voters may propose round s in the current lap by now, as this node sees the committee (event text)."""
        t = self.clock() if t is None else t
        lap = self.lap(s, t)
        return sum(1 for a in self.proposers(s, lap=lap) if self.proposer_at(s, a, lap) <= t)

    def my_slot(self, s, t=None):
        """My proposer slot of round s in the current lap, once its time has come here (I am a voter, the round is due
        and not certified), else None. The node looks every tick (task 1999): asking only every quarter round missed
        every slot shorter than that, and with the one place of generalprobe 7 rounds 0, 2 and 3 stayed open."""
        if not self._due_here(s):
            return None
        me = self.k.account.id
        body = self.open.get(s)
        if me not in self.round_committee(s, body).weights:
            return None
        slot = self.slot_key(s, me, self.lap(s, t))
        with self.lock:
            if self._behind(self._state(s), slot):
                return None
        return slot if self.may_propose(s, me, t, body=body, slot=slot) else None

    def may_propose(self, s, account, t=None, body=None, slot=None) -> bool:
        """`account` is a voter of round s and its proposer time has come (an ask may arrive late: any earlier proposer
        stays allowed). With `slot`: the slot is the account's own in a lap that has begun, and its time in that lap has
        come (a proposer never names a slot of the future, nor another place's slot)."""
        if account not in self.round_committee(s, body if body is not None else self.open.get(s)).weights:
            return False
        t = self.clock() if t is None else t
        if slot is None:
            return t >= self.proposer_at(s, account)
        lap, _ = slot_order(slot)
        return lap >= 0 and slot == self.slot_key(s, account, lap) and t >= self.proposer_at(s, account, lap)

    def evidence(self, s, body) -> list:
        """The commitments and reveals (in that order) of the body's revealers: what the vote request carries so a
        confirmer that missed a message can verify the body."""
        out = []
        with self.lock:
            slots = self.msgs.get(s + 1, {})
            for a in body.get("revealers") or []:
                c = slots.get(a, {}).get("c")
                if c:
                    out.append(c)
            for a in body.get("revealers") or []:
                v = slots.get(a, {}).get("v")
                if v:
                    out.append(v)
        return out

    def ask_records(self, s, body) -> dict:
        """What the vote request carries besides the beacon evidence (task dc24, C): the attestation records of the
        body's relays and revealers (as `seal` puts into a certificate), the TPM purse bindings of those accounts
        (mesh/tpmchip.Book, by gossip since task 96c3) and the certified name-fee bundles that `names.pot_fees` counts for
        round s. Before, a place that lacked ONE of these records by gossip refused the body for good («places»,
        «fees») while the proposer held the record all along. Every record is checked by its taker (`catch_up`)."""
        accounts = sorted(set(body.get("relays") or ()) | set(body.get("revealers") or ()) | set(body.get("places") or {}))
        out = {}
        try:
            att = list(self.attest_records(accounts) or ())[:512]
            if att:
                out["attest"] = att
        except Exception:   # noqa: BLE001 - records are an addition, never a reason not to ask
            pass
        try:
            book = getattr(self.k, "tpm_book", None)
            recs = getattr(book(), "recs", {}) if callable(book) else {}
            tpm = [recs[a] for a in accounts if isinstance(recs.get(a), dict)][:256]
            if tpm:
                out["tpm"] = tpm
        except Exception:   # noqa: BLE001
            pass
        try:
            names = getattr(self.k, "names", None)
            if names is not None:
                fees = []
                for b in names.bundles(limit=10 ** 6):
                    q, fc = b.get("fee"), b.get("fee_cert")
                    if (isinstance(q, dict) and q.get("to") == reward.RULE_ACCOUNT and isinstance(fc, dict)
                            and type(fc.get("epoch")) is int
                            and reward.round_of((fc["epoch"] + 1) * notary.EPOCH_S + self.round_s - 1, self.start, self.round_s) == s):
                        fees.append(b)
                if fees:
                    out["fees"] = fees[:256]
        except Exception:   # noqa: BLE001
            pass
        return out

    def incompatible(self, s, body, slot=None) -> str:
        """'' when the proposer's body of round s verifies here (after the catch-up), else why not. `slot` = the
        proposer slot the ask names: in the first SYMMETRIC_LAPS lap(s) the check is SYMMETRIC (the body must also carry
        every ticket and reveal heard in time here, task 3812 / audit B1); without a slot or from the next lap on it is
        one-way (gp7: a body without a message a place heard late must still certify)."""
        try:
            if body.get("network") != self.network or body.get("round") != s:
                return "another round"
            strict = slot is not None and 0 <= slot_order(slot)[0] < SYMMETRIC_LAPS
            relays, revealers = body["relays"], body.get("revealers")
            if not isinstance(relays, list) or not isinstance(revealers, list) or not isinstance(body.get("seed"), str):
                return "form"
            with self.lock:
                timely = self.beacon.timely(s + 1)
                revs = self.seed_inputs(s + 1)
                known = set(self.beacon.revealed(s + 1))
            if not set(revealers) <= known:
                return "a revealer unknown here"
            if not set(revealers) <= set(timely):
                # task 96c3: a commitment I did not hear in time could have been made after the honest reveals (the
                # seed tried offline); I never vote for a seed over it, also when the proposer carries it
                return "a commitment not heard in time here"
            if not set(revealers) <= set(revs):
                # «seed:chip» (task 5194): only verified chip places feed the seed; a body that lets a free key in is refused
                return "a revealer without a chip place"
            mine = set(self.closing(s + 1))
            if sorted(relays) != sorted(a for a in revealers if a in mine):
                return "closing list is not the chip-signed revealers"
            if self.k.account.id in mine and self.k.account.id not in revealers:
                # task 4de8 (G1): a body that leaves out the voter's own chip-signed, timely reveal takes the voter off
                # the closing list; signed by the very places it leaves out, one chip as proposer took the whole round
                return "my own reveal is left out"
            if strict and not set(revs) <= set(revealers):
                # task 3812 (audit B1, first lap): a proposer that knows seed_{s+1} must not pick which timely reveals
                # (up to a third of them) make the seed; from the next lap on the gp7 one-way rule holds again
                return "a reveal heard in time here is left out"
            if body["seed"] != lottery.seed(lottery.genesis_seed(self.network), s + 1, [revs[a] for a in revealers]).hex():
                return "seed"
            if self._committee_body():
                why = self.places_mismatch(s, body)   # task 0d72: the body names the committee; it must verify here whole
                if why:
                    return why
            elif (body.get("places") or {}) != {a: p for a, p in ((a, self.place_of(a)) for a in relays) if p}:
                return "places"
            led = self.k.ledger
            receipts = [q for q in led.entries() if not reward.is_rule(q)]
            known = {(f, int(c), int(a)) for f, c, a in lottery.ticket_tuples(receipts, s, lambda q: True)}
            timely = {(f, int(c), int(a)) for f, c, a in lottery.ticket_tuples(receipts, s, self.in_time(s))}
            for t in body.get("tickets") or ():
                if (t[0], int(t[1]), int(t[2])) not in known:
                    return "a ticket unknown here"
                if (t[0], int(t[1]), int(t[2])) not in timely:
                    # task 4de8 (G2): the K1 rule holds for the proposer's body too; a ticket heard here after round s
                    # could have been paid after seed_{s+1} was public and ground onto the proposer's own places
                    return "a ticket not heard in time here"
            if strict and timely - {(t[0], int(t[1]), int(t[2])) for t in body.get("tickets") or ()}:
                # task 3812 (security audit 6373 B1, decided 26.12.2026): in the first lap the check is symmetric, so a
                # proposer that knows seed_{s+1} cannot keep only the tickets drawn onto its own places (the left-out
                # tickets' money stayed on the rule account for ever). One-way from the next lap on (gp7: a body WITHOUT
                # a ticket a place heard late must still certify, or two places stand still for a day).
                return "a ticket heard in time here is left out"
            if not strict:
                # task 93e2 (way 2 against the lenient laps): the later laps stay one-way only for what this place heard late
                # (in round s itself, gp7: a split payer cannot stall a round with it); a ticket held here since an EARLIER
                # round had time to reach every place by gossip, so leaving it out is a choice of the proposer, never lateness
                early = self.heard
                got = {(t[0], int(t[1]), int(t[2])) for t in body.get("tickets") or ()}
                for q in receipts:
                    if is_wage_ticket(q) and early.get(_rid(q), LATE) < s:
                        for f, c, a in lottery.ticket_tuples([q], s, lambda x: True):
                            if (f, int(c), int(a)) not in got:
                                return "a ticket held here since an earlier round is left out"
            if {a: int(w) for a, w in (body.get("stakes") or {}).items()} != {a: int(w) for a, w in led.reward_stakes(self.epoch(s)).items()}:
                return "stakes"
            try:
                fees = self.k.names.pot_fees(s, self.start, self.round_s, older=self._whole()) if getattr(self.k, "names", None) else 0
            except Exception:   # noqa: BLE001
                fees = 0
            if int(body.get("fees") or 0) != int(fees):
                return "fees"
            if self._pay_traffic():
                # task b4d1 (§32): the traffic a body names per relay may not exceed what this node's own ledger holds of
                # signed relaying receipts for that round; one-way like the tickets (a proposer that leaves traffic out is
                # the open point B1 of docs/SECURITY-AUDIT-6373.md), so a voter that hears a receipt late never stalls a round
                # over what the proposer left out, but never signs weight it cannot see
                tr = body.get("traffic")
                if not isinstance(tr, dict):
                    return "traffic form"
                mine_t = lottery.traffic_by_account(receipts, s, self.place_of)
                for a, u in tr.items():
                    if type(u) is not int or u < 0 or u > mine_t.get(a, 0):
                        return "traffic not known here"
                if strict:
                    # task 93e2 (found by the decentralisation audit; B1 of 3812 left the traffic one-way in every lap): in
                    # the first lap a proposer must name every relaying receipt this voter heard in time, or it could
                    # name only its own place's traffic (or none) and take the whole relay pot of the round. One-way from
                    # the next lap on, as the tickets (gp7: a receipt heard late elsewhere never stalls a round).
                    seen = self.in_time(s)
                    need = lottery.traffic_by_account([q for q in receipts if is_relay_receipt(q) and seen(q)], s, self.place_of)
                    if any(int(tr.get(a, 0)) < u for a, u in need.items()):
                        return "a relaying receipt heard in time here is left out"
        except Exception as ex:   # noqa: BLE001 - a malformed body is a refusal, never a crash
            return f"malformed ({type(ex).__name__})"
        return ""

    # ---------- two steps to a vote (task gp7): prevote, polka, binding vote, lock ----------
    def _state(self, s) -> dict:
        """My voting state of round s (under the lock): the highest slot I acted in (`cur`), my prevote per slot, my
        binding vote per slot, and the body I am locked on (the last one I voted for, with the polka that justified it)."""
        st = self.votes.get(s)
        if st is None:
            st = self.votes[s] = {"cur": None, "pre": {}, "vote": {}, "lock": None}
        return st

    def _behind(self, st, slot) -> bool:
        """True when `slot` lies below the highest slot I prevoted or voted in (I never go back: Tendermint's rounds)."""
        return st["cur"] is not None and slot_order(slot) < slot_order(st["cur"])

    def polka(self, s, slot, body, prevotes, com=None):
        """The prevotes among `prevotes` that are valid for (round s, `slot`, this body) from distinct places of the
        round's committee, when their weight reaches the threshold; else None."""
        com = com or self.round_committee(s, body)
        d = self.digest(body)
        rid = notary.round_pre_rid(s, slot)
        good = {}
        for v in prevotes or ():
            if isinstance(v, dict) and notary.check_vote(v, com, rid, d):
                good[v["notary"]] = v
        if com.weight(good) < com.threshold:
            return None
        return sorted(good.values(), key=lambda v: v["notary"])

    def _polka_slot(self, s, polka):
        """The slot a polka speaks about (all its prevotes name the same one), or None."""
        slots = set()
        for v in polka or ():
            rid = v.get("rid") if isinstance(v, dict) else None
            head = f"{notary.PRE_PREFIX}{int(s)}/"
            if not (isinstance(rid, str) and rid.startswith(head)):
                return None
            slots.add(rid[len(head):])
        return slots.pop() if len(slots) == 1 else None

    def _prevote(self, s, slot, d, st):
        """Sign (or return) my prevote for digest d in `slot`; None when I prevoted another digest in that slot."""
        have = st["pre"].get(slot)
        if have is not None:
            return have if have["commitment"] == d else None
        v = notary.sign_vote(self.k.account, self.network, self.epoch(s), notary.round_pre_rid(s, slot), d)
        st["pre"][slot] = v
        if st["cur"] is None or slot_order(slot) > slot_order(st["cur"]):
            st["cur"] = slot
        return v

    def _due_here(self, s) -> bool:
        with self.lock:
            return s not in self.certs and s <= self.settled

    # ---------- island healing (task 4357, 31.12.2026): whose stake view do the proposer places hold? ----------
    @staticmethod
    def stakes_key(stakes) -> str:
        """One short key per stake view: the sorted {account: units} of a body's `stakes` (what `incompatible` compares)."""
        try:
            items = sorted((str(a), int(w)) for a, w in (stakes or {}).items())
        except (TypeError, ValueError, AttributeError):
            items = []
        return hashlib.sha256(json.dumps(items, separators=(",", ":")).encode()).hexdigest()[:16]

    def note_view(self, s, account, stakes):
        """A body of round s proposed by `account` carried this stake view: noted per PLACE (one chip = one voice, as in the
        committee). Bodies that fail earlier checks (form, an unknown revealer) say nothing about the stake view."""
        try:
            p = self.place_of(account) if account else None
        except Exception:   # noqa: BLE001
            p = None
        if not p:
            return
        with self.lock:
            by = self.views.setdefault(int(s), {})
            by.setdefault(self.stakes_key(stakes), set()).add(p)
            low = self.now() - KEEP_ROUNDS
            for r in [r for r in self.views if r < low]:
                del self.views[r]

    def minority_view(self, rounds: int = VIEW_ROUNDS, min_places: int = VIEW_MIN_PLACES):
        """Am I the minority? In each of the last `rounds` OPEN rounds with recorded views, another stake view was proposed
        by MORE distinct places than mine (mine = the places that proposed what my ledger derives for that round now),
        and that view has at least `min_places` places. Returns {"rounds", "mine", "others", "places"} or None.
        A tie says nothing (two islands of one place each stay as they are); so does a single other place."""
        led = self.k.ledger
        if not led or not self.open:
            return None
        with self.lock:
            cand = sorted((s for s in self.open if s in self.views and s not in self.certs), reverse=True)[:rounds]
            if len(cand) < rounds:
                return None
            out = {"rounds": sorted(cand), "mine": 0, "others": 0, "places": []}
            for s in cand:
                try:
                    mine_key = self.stakes_key(led.reward_stakes(self.epoch(s)))
                except Exception:   # noqa: BLE001
                    return None
                by = self.views[s]
                mine = len(by.get(mine_key, ()))
                best_key = max((k for k in by if k != mine_key), key=lambda k: (len(by[k]), k), default=None)
                best = len(by[best_key]) if best_key else 0
                if best < min_places or best <= mine:
                    return None
                out["mine"] = max(out["mine"], mine)
                out["others"] = max(out["others"], best)
                out["places"] = sorted(set(out["places"]) | by[best_key])
            return out

    def resync_rounds(self, stamp: str) -> dict:
        """The certificate side of a resync (node.resync): the archive goes aside (never deleted), the certificates minted
        here and the paid totals are forgotten; the beacon memory, the open rounds, my votes and the pending certificates
        stay (the pending ones are the majority's certificates this node could not check: tried again after the resync)."""
        moved = []
        with self.lock:
            self.certs = {}
            self.unarchived = set()
            self.seen_certs = set()
            self.sent_certs, self.sent_heal, self.sent_hist = {}, set(), {}
            self.paid_out, self.paid_out_roles, self.paid_out_fee = {}, {}, {}
            self.paid_roles, self.paid_total, self.paid_days = {}, 0, {}
            self.paid_fee_roles, self.paid_fee_days = {}, {}
            self.paid_known = True
            self.views = {}
            if os.path.exists(self.cert_path):
                try:
                    os.replace(self.cert_path, f"{self.cert_path}.island-{stamp}")
                    moved.append(os.path.basename(self.cert_path))
                except OSError as e:
                    self.k.event("error", f"resync: the certificate archive could not be set aside: {e}")
        self.save()
        return {"moved": moved}

    def prevote_for(self, s, body, pv, slot, unlock=None):
        """Step 1, as a place of the round: my PREVOTE for the proposer's body in its slot («I can verify it», not
        binding). pv = the proposer's own prevote (proves who asks and that the slot is its own). Refused when the body
        does not verify here (`incompatible`), when the slot lies below the last one I acted in, when I prevoted another
        body in that slot, or when I am LOCKED on another body and the ask carries no polka for this one from a slot at
        or after my lock (`unlock`)."""
        if not isinstance(body, dict) or not isinstance(slot, str) or not isinstance(pv, dict):
            return None
        com = self.round_committee(s, body)
        if self.k.account.id not in com.weights or not self._due_here(s):
            return None
        d = self.digest(body)
        if not (notary.check_vote(pv, com, notary.round_pre_rid(s, slot), d) and self.may_propose(s, pv["notary"], body=body, slot=slot)):
            return None
        with self.lock:
            st = self._state(s)
            if self._behind(st, slot):
                return None
            have = st["pre"].get(slot)
            if have is not None:
                return have if have["commitment"] == d else None
            lock = st["lock"]
        if lock is not None and lock["digest"] != d:
            k = self._polka_slot(s, unlock)
            if k is None or slot_order(k) < slot_order(lock["slot"]) or slot_order(k) > slot_order(slot) \
                    or self.polka(s, k, body, unlock, com) is None:
                self.k.event("round", f"Round {s}: locked on another body (slot {lock['slot']}), the proposer shows no "
                                      f"polka for this one, no prevote", round=s, how="open")
                return None
        why = self.incompatible(s, body, slot)
        if why:
            self.k.event("round", f"Round {s}: the proposer's inputs do not verify here ({self._why_text(s, body, why)}), no prevote", round=s, how="open")
            return None
        with self.lock:
            st = self._state(s)
            if self._behind(st, slot):
                return None
            v = self._prevote(s, slot, d, st)
        self.save()
        return v

    def _vote(self, s, slot, body, d, polka, com, st, pv=None):
        """Sign (or return) my binding vote for digest d in `slot` and lock on the body (under the lock). The lock keeps
        the proposer's binding vote `pv` too (task dc24, A): with it a locked place can ask the other locked places for
        their stored votes and assemble the certificate itself when the proposer withholds it (Node._round_round)."""
        have = st["vote"].get(slot)
        if have is not None:
            return have if have["commitment"] == d else None
        v = notary.sign_vote(self.k.account, self.network, self.epoch(s), round_rid(s, slot), d)
        st["vote"][slot] = v
        st["lock"] = {"slot": slot, "digest": d, "body": body, "polka": polka, "pv": pv if pv is not None else v}
        if st["cur"] is None or slot_order(slot) > slot_order(st["cur"]):
            st["cur"] = slot
        return v

    def _certify_now(self, s, slot, body, votes):
        """Task dc24 (A): binding votes of one slot that reach the threshold are a certificate, whoever holds them. Before,
        only the proposer assembled it; one that collected the votes and withheld the certificate (after showing two
        bodies to two halves of the places) stalled the round for good: the places were locked, nobody certified. The
        certificate is taken here and queued (`new_certs`) for the node to spread. Returns it, or None below the threshold."""
        try:
            cert = self.certificate(s, slot, body, [v for v in votes if isinstance(v, dict)])
        except Exception:   # noqa: BLE001 - a malformed vote is no reason to crash the voter
            return None
        if cert is None:
            return None
        sealed = self.seal(cert)
        if self.take_round_cert(sealed):
            self.first_sight(sealed)   # spread once by the node (drain_certs), not again when it comes back
            with self.lock:
                self.new_certs.append(sealed)
            self.k.event("round", f"Round {s}: certificate assembled from the votes held here ({len(cert['votes'])} votes)",
                         round=s, how="self_certified")
        return sealed

    def vote_for(self, s, body, pv, slot=None, polka=None):
        """Step 2, as a place of the round: my binding VOTE for the proposer's body in its slot. pv = the proposer's own
        vote (who asks), polka = prevotes of at least two thirds of the places for exactly this body in this slot: the
        proof that the body is not a dead end. The body must verify here too; one vote per slot, never for a slot
        below the last one I acted in; the vote LOCKS me on this body (prevote_for). An ask of 0.99 or older (no slot,
        no polka) gets no vote."""
        if not isinstance(body, dict) or not isinstance(slot, str) or not isinstance(pv, dict) or not isinstance(polka, list):
            return None
        com = self.round_committee(s, body)
        if self.k.account.id not in com.weights or not self._due_here(s):
            return None
        d = self.digest(body)
        if not (notary.check_vote(pv, com, round_rid(s, slot), d) and self.may_propose(s, pv["notary"], body=body, slot=slot)):
            return None
        return self._vote_checked(s, slot, body, d, polka, com, pv=pv)

    def _vote_checked(self, s, slot, body, d, polka, com, pv=None):
        with self.lock:
            st = self._state(s)
            if self._behind(st, slot):
                return None
            have = st["vote"].get(slot)
            if have is not None:
                return have if have["commitment"] == d else None
        good = self.polka(s, slot, body, polka, com)
        if good is None:
            return None
        why = self.incompatible(s, body, slot)
        if why:
            self.k.event("round", f"Round {s}: the proposer's inputs do not verify here ({self._why_text(s, body, why)}), no vote", round=s, how="open")
            return None
        with self.lock:
            st = self._state(s)
            if self._behind(st, slot):
                return None
            v = self._vote(s, slot, body, d, good, com, st, pv=pv)
        self.save()
        if v is not None and pv is not None and pv.get("notary") != self.k.account.id:
            # task dc24 (A): the proposer's vote and mine may already be the threshold (two of three places): then the
            # certificate exists here and now, whatever the proposer does with the votes it collects
            self._certify_now(s, slot, body, [pv, v])
        return v

    def commit(self, s, slot, body, polka):
        """The proposer's own binding vote on its body once the polka is in (step 2 starts with it)."""
        if not isinstance(body, dict) or not isinstance(slot, str) or not isinstance(polka, list):
            return None
        com = self.round_committee(s, body)
        if self.k.account.id not in com.weights or not self._due_here(s) or not self.may_propose(s, self.k.account.id, body=body, slot=slot):
            return None
        return self._vote_checked(s, slot, body, self.digest(body), polka, com)

    def propose(self, s, body=None):
        """As a voter of round s whose proposer time in the current lap has come: what I ask the places to prevote on.
        {"slot", "body", "pv" (my prevote), "unlock" (the polka of my lock, when I am locked)}; None when it is not my
        slot yet, when I moved past my slot of this lap already (the next lap brings a new one), when the round is
        certified or not due here, or when I am no voter of it. A proposer that is LOCKED proposes the body of its
        lock (Tendermint: never its own view against a body that two thirds could verify); else its own view (`body`:
        a body given instead of it, for the tests of what a dishonest proposer may present)."""
        if not self._due_here(s):
            return None
        me = self.k.account.id
        with self.lock:
            st = self._state(s)
            lock = st["lock"]
            body = lock["body"] if lock else (body if isinstance(body, dict) else None)
        changed = False
        if body is None:
            body, changed = self._fresh_open(s)
        com = self.round_committee(s, body)
        if me not in com.weights:
            return None
        if changed:
            self.k.event("round", f"Round {s}: my view of its inputs changed since it opened "
                                  f"({self._stakes_text(body.get('stakes'))}), proposing the current one", round=s, how="open")
        slot = self.slot_key(s, me, self.lap(s))
        if not self.may_propose(s, me, body=body, slot=slot):
            return None
        self.note_view(s, me, body.get("stakes"))
        d = self.digest(body)
        with self.lock:
            st = self._state(s)
            if self._behind(st, slot):
                return None
            pv = self._prevote(s, slot, d, st)
        if pv is None:
            return None
        self.save()
        return {"slot": slot, "body": body, "pv": pv, "unlock": lock["polka"] if lock else None}

    LEDGER_FIELDS = ("tickets", "places", "stakes", "fees", "traffic")   # the parts of a body that follow the ledger, not the beacon

    def _fresh_open(self, s) -> tuple:
        """My own view of round s as it is NOW, kept as the open body. Up to 0.150 the body derived when the round was
        settled was proposed unchanged for as long as the round stayed open, while `incompatible` checked every other
        proposer's body against the LIVE ledger: a node whose stake view changed after that moment (a statement
        admitted or parked later; 30.12.2026, task 532c: the PC's bodies of rounds 278 and 279 carried no staker, its
        ledger counted one from 18:20 on, the places' bodies for 280-289 the other way round) proposed a body it would
        not prevote for itself and refused everybody else's, and no round certified for three hours. The beacon part
        (seed, closing list, revealers) stays what the open body holds (the beacon of an old round may be gone, KEEP_ROUNDS);
        tickets, places, stakes and fees follow the ledger as it is now. Returns (body, changed); the caller writes
        the event, and only as a place of the round (0.152: the entry point said «proposing» too)."""
        fresh = self.body(s)
        with self.lock:
            old = self.open.get(s)
            if old is None:
                self.open[s] = fresh
                return fresh, False
            body = dict(old)
            for k in self.LEDGER_FIELDS:
                if k in fresh:
                    body[k] = fresh[k]
                else:
                    body.pop(k, None)
            changed = self.digest(body) != self.digest(old)
            if changed:
                self.open[s] = body
        return body, changed

    @staticmethod
    def _stakes_text(stakes) -> str:
        """{account: units} as «2 staker(s): da857c50 2.54e+29, f05a1ade 1.2e+28» (short ids, amounts in units, so two
        nodes' logs show WHICH staker and WHICH statement differ, not only the count; 0.152, task 532c: «1 staker(s) in the
        body, 1 here» was all the log said while the amounts differed)."""
        st = {a: int(w) for a, w in (stakes or {}).items() if isinstance(a, str)}
        if not st:
            return "0 staker(s)"
        return f"{len(st)} staker(s): " + ", ".join(f"{a[:8]} {w:.3g}" for a, w in sorted(st.items()))

    def _why_text(self, s, body, why: str) -> str:
        """The reason of `incompatible` for the event text; for «stakes» with both lists (task 532c: six nodes said
        «stakes» for three hours and nobody could tell from the logs which side held the staker or which statement)."""
        if why == "stakes":
            try:
                mine = self.k.ledger.reward_stakes(self.epoch(s))
            except Exception:   # noqa: BLE001 - a log detail never breaks a vote
                return why
            return f"stakes: body {self._stakes_text(body.get('stakes'))}, here {self._stakes_text(mine)}"
        return why

    def certificate(self, s, slot, body, votes):
        """The round certificate from the binding votes of one slot, or None below the threshold."""
        return notary.make_cert(body, "round", votes, self.round_committee(s, body), slot=slot)

    def answer(self, s, header):
        """A vote request for round s (node._vote_ask): the catch-up with what it carries, then step 1 (no polka: my
        prevote) or step 2 (polka: my vote). None for an ask of the one-step form (0.99 and older)."""
        body, slot = header.get("body"), header.get("slot")
        if not isinstance(body, dict) or not isinstance(slot, str):
            return None
        self.catch_up(s, body, header.get("reveals"), header.get("tickets"),
                      attest=header.get("attest"), tpm=header.get("tpm"), fees=header.get("fees"))
        self._note_asked_view(s, body, header.get("pv"), slot)
        if isinstance(header.get("polka"), list):
            return self.vote_for(s, body, header.get("pv"), slot, header["polka"])
        return self.prevote_for(s, body, header.get("pv"), slot, header.get("unlock"))

    def _note_asked_view(self, s, body, pv, slot):
        """The stake view of a proposer's body, noted for island healing (task 4357) BEFORE any answer is decided: a
        body I refuse because its slot lies behind the one I acted in, because I am locked, or because a reveal is
        unknown here still shows which view that place holds (31.12.2026 16:00: the phone B proposed in every lap, so the
        asks of the three other places were «behind» and its view count never filled). Only an AUTHENTICATED proposer
        counts: its own prevote `pv` must sign exactly this body in this slot and its account must be a place of the
        round, so nobody can plant views and talk an honest place into a resync."""
        if not isinstance(body, dict) or not isinstance(pv, dict) or not isinstance(slot, str):
            return
        try:
            com = self.round_committee(s, body)
            if pv.get("notary") not in com.weights:
                return
            if notary.check_vote(pv, com, notary.round_pre_rid(s, slot), self.digest(body)):
                self.note_view(s, pv["notary"], body.get("stakes"))
        except Exception:   # noqa: BLE001 - a note, never a reason not to answer
            pass

    def lock_of(self, s):
        """The body this node is locked on for round s (it voted for it), or None."""
        with self.lock:
            st = self.votes.get(s)
            return st["lock"] if st else None

    def drain_certs(self) -> list:
        """The certificates my own binding vote completed since the last call (task dc24, A): the node spreads them."""
        with self.lock:
            out, self.new_certs = self.new_certs, []
        return out

    def _take_records(self, attest=None, tpm=None, fees=None) -> bool:
        """Records a vote request or a certificate carries (task dc24, C), each checked by its own book: attestation
        records (`take_attest`, as `_take_evidence` did already), TPM purse bindings (node.tpm_book) and certified
        name-fee bundles (names.add_bundle). An account whose attestation record changed loses its `_chip_signed`
        cache (G). True when anything was new here."""
        changed = False
        recs = [r for r in (attest or [])[:512] if isinstance(r, dict)]
        if recs:
            try:
                if self.take_attest(recs):
                    changed = True
                self.forget_chip(r.get("account") for r in recs if isinstance(r.get("account"), str))
            except Exception:   # noqa: BLE001
                pass
        recs = [r for r in (tpm or [])[:256] if isinstance(r, dict)]
        if recs:
            try:
                book = getattr(self.k, "tpm_book", None)
                book = book() if callable(book) else None
                for r in recs:
                    if book is not None and book.take(r):
                        changed = True
            except Exception:   # noqa: BLE001
                pass
        recs = [b for b in (fees or [])[:256] if isinstance(b, dict)]
        if recs:
            try:
                names = getattr(self.k, "names", None)
                for b in recs:
                    if names is not None and names.add_bundle(b):
                        changed = True
            except Exception:   # noqa: BLE001
                pass
        return changed

    def catch_up(self, s, body, reveals=None, tickets=None, attest=None, tpm=None, fees=None) -> bool:
        """A vote request for round s brought the proposer's body and its evidence: the commitments and reveals of
        round s+1 of its revealers (signed by their accounts and chips; a reveal I missed counts, a commitment I never
        saw in time is kept but moves no seed here, task 96c3), wage tickets (signed payments, my ledger judges
        them) and, since task dc24, the records the body's verification needs (`ask_records`: attestations, TPM
        bindings, fee bundles; each checked by its book). Not after the round is certified here."""
        if not isinstance(body, dict) or body.get("round") != s or body.get("network") != self.network:
            return False
        with self.lock:
            if s in self.certs:
                return False
        changed = self._take_records(attest, tpm, fees)
        msgs = [m for m in (reveals or [])[:4096] if isinstance(m, dict) and m.get("round") == s + 1 and ("c" in m or "nonce" in m)]
        for m in sorted(msgs, key=lambda m: 0 if "c" in m else 1):   # commitments first, then the reveals
            if self._take(m, None, history=True):
                changed = True
        if tickets:
            r = self.k.ledger.absorb_list([q for q in tickets if is_wage_ticket(q)][:4096])
            if r.get("new"):
                changed = True
                # heard now = in the round of the ask, which is after round s: these tickets are NOT in time here. The
                # asker held them in time; if our bodies still differ because of them, we disagree, and that is right:
                # a confirmer never counts a ticket it did not see in time (audit K1).
                self.note_heard(tickets)
        if changed:   # my own view of the round is derived again (the round stays open: the node keeps proposing it
            with self.lock:   # in its slot; before, a popped round was never proposed by this node again)
                if s in self.open:
                    self.open[s] = self.body(s)   # the beacon part changed here (reveals, tickets): the whole body anew
        return changed

    def cert_digest(self, cert) -> str:
        try:
            return hashlib.sha256(json.dumps([cert["round"], cert["epoch"], sorted(v["notary"] for v in cert["votes"]),
                                              cert.get("slot")], sort_keys=True).encode()).hexdigest()
        except (KeyError, TypeError, ValueError):
            return ""

    def first_sight(self, cert) -> bool:
        """True the first time this certificate passes here: a node passes every well-formed certificate on ONCE, also one
        it cannot check yet (generalprobe 4: a node with another view dropped the certificates, its neighbours behind it
        never got them)."""
        d = self.cert_digest(cert)
        if not d:
            return False
        with self.lock:
            if d in self.seen_certs:
                return False
            if len(self.seen_certs) > 65536:
                self.seen_certs.clear()
            self.seen_certs.add(d)
            return True

    def seal(self, cert) -> dict:
        """My certificate with what a node of another view needs to check it (self-carrying, task da90): the commitments
        and reveals of the rounds of its committee (s-1 to s+1) and the attestation records of its phone places."""
        if not isinstance(cert, dict) or not isinstance(cert.get("round"), dict):
            return cert
        s = int(cert["round"]["round"])
        ev = []
        with self.lock:
            for r in range(s + 2 - PLACE_WINDOW, s + 2):
                for acc in sorted(self.msgs.get(r, {})):
                    ev += [m for m in (self.msgs[r][acc].get("c"), self.msgs[r][acc].get("v")) if m]
        accounts = sorted({v["notary"] for v in cert.get("votes") or () if isinstance(v, dict)}
                          | set(cert["round"].get("relays") or ()) | set(cert["round"].get("places") or {}))
        try:
            att = list(self.attest_records(accounts) or ())
        except Exception:   # noqa: BLE001 - evidence is an addition
            att = []
        return dict(cert, ev=ev[:4096], attest=att[:512])

    def _take_evidence(self, cert, s):
        for m in sorted((m for m in (cert.get("ev") or [])[:4096] if isinstance(m, dict)
                         and type(m.get("round")) is int and s + 1 - PLACE_WINDOW < m["round"] <= s + 1),
                        key=lambda m: (m["round"], 0 if "c" in m else 1)):
            self._take(m, None, history=True)   # signed by their accounts (and chips): checked in _take/closing
        self._take_records(attest=cert.get("attest"))

    def take_round_cert(self, cert) -> bool:
        """A round certificate (my own collection or gossip): its evidence is taken first (reveals, attestations), then it
        is checked against the round's committee (its chip places, else the stakers, round_committee); the certified body
        is minted here (whatever my own view was), the round is closed. A certificate I cannot check yet waits in
        `pending` and is tried again every tick. A node that holds a WEAKER certificate of the round (one that falls to
        2/3 or below once the places of the new one count too: a late node fed a one-chip forgery first, a node that was
        cut off and certified its own rounds alone) takes the stronger one instead (`_replace`). True when it was minted
        here now."""
        try:
            if not (isinstance(cert, dict) and isinstance(cert.get("round"), dict) and type(cert.get("epoch")) is int
                    and isinstance(cert.get("votes"), list) and (cert.get("slot") is None or isinstance(cert["slot"], str))):
                return False
            body = cert["round"]
            s = int(body["round"])
            if (body["network"] != self.network or not isinstance(body["relays"], list) or not isinstance(body["seed"], str)
                    or not isinstance(body.get("places") or {}, dict) or not all(isinstance(a, str) for a in body["relays"])):
                return False
        except (KeyError, TypeError, ValueError):
            return False
        if s > self.now() or s <= self._pruned():
            return False   # a round that cannot be certified yet, or one a checkpoint covers
        e = self.epoch(s)
        if cert["epoch"] != e:
            return False
        with self.lock:
            old = self.certs.get(s)
        if old is not None and self.cert_digest(old) == self.cert_digest(cert):
            return False
        self._take_evidence(cert, s)
        places = body.get("places") or {}
        if any(self.place_of(a) and self.place_of(a) != p for a, p in places.items()):
            return False   # names a place differently from what this node knows: wrong, not waiting
        if self._committee_body():   # task 0d72: the body's places are the committee; each must be a binding this node can check
            if not places or any(not isinstance(p, str) or not p or not self.place_of(a) for a, p in places.items()):
                return self._hold(s, cert)   # a place unknown here (its attestation record may still come): waits, never counts
            if old is None and self.now() <= s + DOUBT_ROUNDS and self.missing_places(s, places):
                return self._hold(s, cert)   # leaves out a place I saw revealing: a stronger certificate gets DOUBT_ROUNDS to come
        if old is not None:
            return self._replace(s, old, cert)
        com = self.round_committee(s, body)
        if not notary.check_cert(cert, com):
            return self._hold(s, cert)
        with self.lock:
            if s in self.certs:
                return False
        if self._holds_other_body(s, body):
            # task dc24 (E): the ledger holds rule receipts of ANOTHER body of this round and no certificate for it (a
            # lost archive, a round once minted from a body later unrecorded half-way): record_rule would skip the ids
            # it holds and this node would report the certified body while keeping the other one's money. The
            # certificate is the only proof there is: the other body's receipts go, the certified body is minted whole.
            self._unmint(s, cert, f"the ledger held rule receipts of another body without a certificate; the certified "
                                  f"body ({len(cert['votes'])} votes) replaces them")
            return True
        with self.lock:
            if s in self.certs:
                return False
            self.certs[s] = cert
            self.pending.pop(s, None)
            self._archive(cert)
        try:
            self._mint(body, "certified")
        except Exception as ex:   # noqa: BLE001 - a body the ledger refuses (over the reward, pruned round) is logged, never a crash
            self.k.event("error", f"round {s}: certified body refused: {ex}")
            with self.lock:
                self.open.pop(s, None)
                self.settled = max(self.settled, s)
            self.save()
        return True

    def _hold(self, s, cert) -> bool:
        """A certificate this node cannot take now waits in `pending` (retry_pending tries it again every quarter round)."""
        with self.lock:
            keep = self.pending.setdefault(s, [])
            d = self.cert_digest(cert)
            if all(self.cert_digest(c) != d for c in keep) and len(keep) < 8:
                keep.append(cert)
            while len(self.pending) > PENDING_CERTS:   # the oldest round goes first: a newer one is asked again
                self.pending.pop(min(self.pending))
        return False

    def _replace(self, s, old, cert) -> bool:
        """Fork choice of a round (task da90, review): the committee over BOTH bodies (their closing lists and the
        revealers seen here); the new certificate replaces the one held only when it has more than 2/3 of that committee
        and the held one has not. Honest nodes never hold a certificate an honest majority did not sign, so they never
        replace one; a node that took a forgery or certified alone heals as soon as the real certificate arrives."""
        both = {"relays": sorted(set(old["round"].get("relays") or []) | set(cert["round"]["relays"])),
                "places": dict(old["round"].get("places") or {}, **(cert["round"].get("places") or {}))}   # «committee:body»: both bodies' places
        com = self.round_committee(s, both)
        if self.digest(old["round"]) == self.digest(cert["round"]):
            # the same body with another set of votes: the same money, nothing to choose. A copy with MORE valid votes
            # replaces the one held (task 0d72: a voter's own copy holds the threshold votes only, dc24 `_certify_now`,
            # and lost a tie against an island's certificate by the digest); the round stays settled as it is.
            if notary.cert_weight(cert, com) > notary.cert_weight(old, com):
                with self.lock:
                    self.certs[s] = cert
                    self._archive(cert)
            return False
        new_ok, old_ok = notary.check_cert(cert, com), notary.check_cert(old, com)
        if not new_ok:
            if old_ok:
                return False
            # TWO ISLANDS (task 4ce2, 26.12.2026): NEITHER certificate reaches two thirds of the places of both bodies,
            # because each was signed by a place that saw nobody else: the PC and phone A, cut off from each other
            # (the phone's tunnel was down), both certified round 0 of the new network alone and paid themselves the
            # whole round. Before, `check_cert` on the new one failed here and every node kept its own for good: the
            # fork of an island never healed (generalprobe 4 again). Now the two are ranked like two full certificates
            # (`_rank`: more distinct places that signed, then the smaller digest of the body), the same on every
            # node, so the whole network ends on one of them; the loser's rule receipts leave the ledger (_unmint).
            # A certificate nobody of the committee signed is still nothing.
            if not self._signers(cert, com) or self._rank(cert, com) <= self._rank(old, com):
                return False
        elif old_ok:
            # TWO FULL certificates of one round (task dc24, B; docs/REWARD.md §24 item 2: with three places a proposer
            # shows body X to one place and body Y to the other and collects {M, A} and {M, B}). Before, whichever came
            # first stayed: the round's money split across honest nodes for good. Now every node ranks them alike:
            # more distinct places, then the smaller digest of the round body; the places that signed both are evidence.
            self._note_double_signers(s, old, cert)
            if self._rank(cert, com) <= self._rank(old, com):
                return False
        self._unmint(s, cert, f"a stronger certificate ({len(cert['votes'])} votes) replaced the one held here "
                              f"({len(old.get('votes') or [])} votes)")
        return True

    @staticmethod
    def _signers(cert, com) -> set:
        """The committee members whose votes in `cert` are valid for its subject (ids outside the committee count nothing)."""
        sub = notary.subject(cert)
        if sub is None or not isinstance(cert.get("votes"), list):
            return set()
        return {v["notary"] for v in cert["votes"][:4096] if isinstance(v, dict) and notary.check_vote(v, com, sub[0], sub[1])}

    def _rank(self, cert, com) -> tuple:
        """The order between two full certificates of one round (task dc24, B): more distinct places that signed first,
        with «committee:body» then the body that names more distinct places (task 0d72: two islands of two places each
        hold two votes; the body that saw the bigger network wins, the same on every node), then the smaller digest of the
        round body (the digest is a hex string: its order is the same everywhere)."""
        d = self.digest(cert["round"]) or ""
        named = len(set((cert["round"].get("places") or {}).values())) if self._committee_body() else 0
        return (notary.cert_weight(cert, com), named, tuple(255 - c for c in bytes.fromhex(d)) if d else ())

    def _note_double_signers(self, s, a, b):
        """Places whose votes sit in both certificates of one slot for two different digests (evidence, `equivocations`)."""
        try:
            if a.get("slot") != b.get("slot") or self.digest(a["round"]) == self.digest(b["round"]):
                return
            by_place = {}
            for v in (a.get("votes") or []):
                if isinstance(v, dict):
                    by_place[self.place_of(v.get("notary")) or v.get("notary")] = v
            with self.lock:
                for v in (b.get("votes") or []):
                    if not isinstance(v, dict):
                        continue
                    p = self.place_of(v.get("notary")) or v.get("notary")
                    o = by_place.get(p)
                    if o is not None and o.get("commitment") != v.get("commitment") and (s, p) not in self.double_votes:
                        self.double_votes[(s, p)] = [o, v]
                        while len(self.double_votes) > 4096:
                            self.double_votes.pop(min(self.double_votes))
        except (KeyError, TypeError, ValueError):
            pass

    def _unmint(self, s, cert, why: str):
        """The rule receipts of round s leave the ledger, `cert` is held and its body minted instead (the fork choice,
        and task dc24 E: a ledger that holds another body's receipts without any certificate)."""
        led = self.k.ledger
        with led.lock:
            gone = [q for q in list(led.redeemed.values())
                    if reward.is_rule(q) and (q.get("chip") or {}).get("round") == s]
            for q in gone:
                led._unrecord(q)
        with self.lock:
            self.certs[s] = cert
            self.pending.pop(s, None)
            self.paid_out.pop(s, None)
            self.paid_out_roles.pop(s, None)
            self.paid_out_fee.pop(s, None)
            self._archive(cert)
        self._paid_add(gone, sign=-1)   # the money of the weaker body leaves my totals, the stronger body's comes below
        self.k.event("round", f"Round {s}: {why}; {len(gone)} rule receipt(s) taken back", round=s, how="replaced")
        try:
            self._mint(cert["round"], "certified")
        except Exception as ex:   # noqa: BLE001
            self.k.event("error", f"round {s}: certified body refused: {ex}")

    @staticmethod
    def _same_receipt(a, b) -> bool:
        """Two rule receipts of one number say the same (payee, amount, reference, role and round)."""
        return (a.get("to"), a.get("amount"), a.get("reference"), a.get("chip")) == (b.get("to"), b.get("amount"), b.get("reference"), b.get("chip"))

    def _other_body(self, s, held, want) -> list:
        """The rule receipts of round s in `held` that are NOT receipts of the body deriving `want`: a number the body
        does not reach, or the same number with another payee or amount. Two bodies of one round share the numbers
        (the rule account counts round << 32 | index), so the ids alone tell nothing (task dc24, E)."""
        by_id = {_rid(q): q for q in want}
        return [q for q in held if reward.is_rule(q) and (q.get("chip") or {}).get("round") == s
                and (_rid(q) not in by_id or not self._same_receipt(by_id[_rid(q)], q))]

    def _holds_other_body(self, s, body) -> int:
        """How many rule receipts of round s the ledger holds that are NOT receipts of `body` (task dc24, E): the money of
        another body of the round, with no certificate behind it here (else `_replace` judges)."""
        led = self.k.ledger
        try:
            want = self._derive(body)
        except Exception:   # noqa: BLE001 - the mint below reports a body the rule refuses
            return 0
        with led.lock:
            return len(self._other_body(s, list(led.redeemed.values()), want))

    def retry_pending(self, force=False) -> int:
        """Certificates that could not be checked when they came (a place's attestation, a reveal or an earlier round
        missing here) are tried again every quarter round, oldest round first. Returns how many were minted now."""
        if not self.pending or (not force and time.time() - self.__dict__.get("_retried", 0) < self.round_s / 4):
            return 0
        self._retried = time.time()
        n = 0
        with self.lock:
            wait = sorted(self.pending.items())
        for s, certs in wait:
            for c in list(certs):   # every one of the round is tried: a stronger one replaces the first (_replace, task 0d72)
                if self.take_round_cert(c):
                    n += 1
        if n:
            self.k.save_ledger()
        return n

    # ---------- loop ----------
    def tick(self):
        if not self.on or not self.k.ledger:
            return
        r = self.now()
        if r < 0:
            return
        if not self.healed:   # certified rounds whose rule receipts a crash took from the ledger (task 6246)
            self.healed = True
            try:
                self.heal_minted()
            except Exception as e:   # noqa: BLE001
                self.k.event("error", f"rounds: heal: {e}")
            if not self.paid_known:   # rounds.json of 0.104 or older: the totals since round 0 from the archive (task 909d)
                try:
                    self.rebuild_paid()
                except Exception as e:   # noqa: BLE001
                    self.k.event("error", f"rounds: paid totals: {e}")
        if self.relaying():
            self._publish(r)
        self._resend(r)
        # parked tickets are offered to the ledger every tick, not only at the settlement: a ticket counts for its round
        # only if it entered the list DURING that round (audit K1), and the money of the first tickets comes from a round
        # settled seconds before (lab: round 0 is settled 5 s into round 2, the tickets are bought 10 s in)
        self._unpark()
        try:
            self._buy_ticket(r)
        except Exception as e:   # noqa: BLE001
            self.k.event("error", f"wage ticket: {e}")
        took = self.k.ledger.retry_stakes()   # stake statements that waited for the round that paid their money
        if took:
            self.k._gossip({"type": "stake", "recs": took})
        self.settle_due()
        self.retry_pending()
        if hasattr(self.k, "_resync_check"):   # island healing (task 4357): a minority view resyncs from the network
            try:
                self.k._resync_check()
            except Exception as e:   # noqa: BLE001
                self.k.event("error", f"resync check: {e}")
        if self.open:
            try:
                self.drop_dead()   # rounds a checkpoint covers or whose messages are gone (task 9c9d)
            except Exception as e:   # noqa: BLE001
                self.k.event("error", f"rounds: dead: {e}")
        self.warn_stuck(r)
        if self.open and hasattr(self.k, "_round_round"):   # open rounds: collect the confirmers' votes (audit K4)
            self.k._round_round()

    def warn_stuck(self, r=None, t=None) -> bool:
        """One History line when no round was certified for more than STUCK_WARN rounds, repeated every STUCK_WARN_S while
        it goes on, and one line when it is over (task b235, owner 24.12.2026: «Rounds should not get stuck»;
        the stall of 23./24.12. ran 17 hours unseen). The app shows the same on Home (rounds.stuck)."""
        t = time.time() if t is None else t
        n = self.stuck(r)
        if n > STUCK_WARN:
            last = self.__dict__.get("_stuck_warned")
            if last and t - last < STUCK_WARN_S:
                return False
            self._stuck_warned = t
            h = n * self.round_s / 3600
            when = f"{h:.0f} h" if h >= 1 else f"{n} rounds"
            self.k.event("round", f"No round certified for {when} ({n} rounds): the chip places are away or disagree; "
                                  f"no relay or stake reward is paid until they certify again", how="stuck", rounds=n)
            return True
        if self.__dict__.get("_stuck_warned"):
            self._stuck_warned = 0
            self.k.event("round", "Rounds certify again", how="unstuck", rounds=n)
        return False

    def run(self):
        while self.k.running:
            try:
                self.tick()
            except Exception as e:   # noqa: BLE001
                self.k.event("error", f"rounds: {e}")
            time.sleep(max(1.0, min(5.0, self.round_s / 10)))

    @staticmethod
    def _day(t) -> str:
        return time.strftime("%Y-%m-%d", time.localtime(t))

    def _round_of(self, q) -> int:
        """The round of a rule receipt («reward:<round>»), -1 if it carries none."""
        try:
            return int(str(q.get("reference") or "").split(":")[1])
        except (IndexError, ValueError):
            return -1

    def _paid_add(self, receipts, sign: int = 1):
        """Rule receipts to me enter (or, sign -1, leave) the totals since round 0 and the day buckets (task 909d).
        The day is the local day of the round's start (the settlement runs 1-2 rounds later: the same day but at midnight)."""
        me = self.k.account.id
        with self.lock:
            for q in receipts or ():
                if q.get("to") == me and reward.is_rule(q):
                    role = str((q.get("chip") or {}).get("role") or "relay")
                    self.paid_roles[role] = self.paid_roles.get(role, 0) + sign * int(q["amount"])
                    self.paid_total += sign * int(q["amount"])
                    r = self._round_of(q)
                    day = self.paid_days.setdefault(self._day(self.round_start(r) if r >= 0 else time.time()), {})
                    day[role] = max(0, day.get(role, 0) + sign * int(q["amount"]))
                    fee = reward.fee_part(q)   # the share of it that came from fees, not from the issuance (task e5bb)
                    if fee:
                        self.paid_fee_roles[role] = self.paid_fee_roles.get(role, 0) + sign * fee
                        fd = self.paid_fee_days.setdefault(self._day(self.round_start(r) if r >= 0 else time.time()), {})
                        fd[role] = max(0, fd.get(role, 0) + sign * fee)
                        if r >= 0:
                            mf = self.paid_out_fee.setdefault(r, {})
                            mf[role] = max(0, mf.get(role, 0) + sign * fee)
                            if mf[role] <= 0:
                                del mf[role]
                            if not mf:
                                del self.paid_out_fee[r]
                    if r >= 0:   # by round and role: the app's Staking card says what one round brought (task 16d3)
                        m = self.paid_out_roles.setdefault(r, {})
                        m[role] = max(0, m.get(role, 0) + sign * int(q["amount"]))
                        if m[role] <= 0:
                            del m[role]
                        if not m:
                            del self.paid_out_roles[r]
            for role in [r for r, v in self.paid_roles.items() if v <= 0]:
                del self.paid_roles[role]
            for role in [r for r, v in self.paid_fee_roles.items() if v <= 0]:
                del self.paid_fee_roles[role]
            self.paid_total = max(0, self.paid_total)

    def paid_periods(self) -> dict:
        """What the rule paid me by source, each {total, today, week} as digit strings (units), for `earn` in
        /api/status (task 909d): `reward` = the round reward of the chip place (roles relay, route, start = the place
        lot and the wage tickets drawn to it), `stake` = the stakers' share (role confirm). Today and the week from the
        day buckets (local days of the rounds' start), the totals since round 0 (`paid_roles`)."""
        roles = {k: int(v) for k, v in self.paid_by_role().items()}
        now = time.time()
        today, week = self._day(now), {self._day(now - i * 86400) for i in range(7)}
        groups = {"reward": ("relay", "route", "start"), "stake": ("confirm",)}
        out = {}
        with self.lock:
            for name, rs in groups.items():
                tot = sum(roles.get(r, 0) for r in rs)
                t = sum(self.paid_days.get(today, {}).get(r, 0) for r in rs)
                w = sum(v.get(r, 0) for k, v in self.paid_days.items() if k in week for r in rs)
                out[name] = {"total": str(tot), "today": str(min(t, tot)), "week": str(min(w, tot))}
                # of which from fees (name fees, network fees; task e5bb): the rest of the three numbers is issuance
                ft = min(tot, sum(self.paid_fee_roles.get(r, 0) for r in rs))
                fto = sum(self.paid_fee_days.get(today, {}).get(r, 0) for r in rs)
                fw = sum(v.get(r, 0) for k, v in self.paid_fee_days.items() if k in week for r in rs)
                out[name]["fees"] = {"total": str(ft), "today": str(min(fto, t, ft)), "week": str(min(fw, w, ft))}
        return out

    def rebuild_paid(self) -> int:
        """The totals since round 0 from the certificate archive (every certified round, also the ones a checkpoint
        covers): the derivation of a certified body is deterministic, so what the rule paid me is exactly the archive's
        receipts to me. Once, for a rounds.json of 0.104 or older (task 909d: the app's «where your BYTE come from» and
        the stake page's «earned» showed only the receipts after the last checkpoint, one round). Returns the total."""
        roles, total, paid_out, days = {}, 0, {}, {}
        froles, fdays, fout = {}, {}, {}   # the fee part (task e5bb)
        for cert in self.archived(-1, [], limit=10 ** 9):
            try:
                body = cert["round"]
                mine = [q for q in self._derive(body) if q["to"] == self.k.account.id]
            except Exception:   # noqa: BLE001 - a malformed archive line is skipped
                continue
            day = days.setdefault(self._day(self.round_start(int(body["round"]))), {})
            fday = fdays.setdefault(self._day(self.round_start(int(body["round"]))), {})
            for q in mine:
                role = str((q.get("chip") or {}).get("role") or "relay")
                fee = reward.fee_part(q)
                if fee:
                    froles[role] = froles.get(role, 0) + fee
                    fday[role] = fday.get(role, 0) + fee
                    fout.setdefault(int(body["round"]), {})[role] = fout.get(int(body["round"]), {}).get(role, 0) + fee
                roles[role] = roles.get(role, 0) + q["amount"]
                total += q["amount"]
                day[role] = day.get(role, 0) + q["amount"]
            if mine:
                paid_out[int(body["round"])] = sum(q["amount"] for q in mine)
        with self.lock:
            self.paid_roles, self.paid_total, self.paid_known = roles, total, True
            self.paid_days = {k: v for k, v in days.items() if v}
            self.paid_fee_roles, self.paid_fee_days = froles, {k: v for k, v in fdays.items() if v}
            for s_, m in fout.items():
                self.paid_out_fee[s_] = m
            for s, a in paid_out.items():
                self.paid_out.setdefault(s, a)
        self.save()
        return total

    def paid_by_role(self) -> dict:
        """What the rule paid to this account SINCE ROUND 0, summed by the role of the receipts (relay, confirm = staking,
        route = wage tickets out, start): the app's «where your BYTE come from» (task 27a7). From the totals kept in
        rounds.json (task 909d: a checkpoint deletes the receipts; the old count over the list showed one round after
        every checkpoint); a node without them yet (first tick, lab objects) counts the list, recounted when it grew."""
        roles = self.__dict__.get("paid_roles")
        if roles:
            return {k: str(v) for k, v in roles.items()}
        led = self.k.ledger
        if not led:
            return {}
        n = len(led.redeemed)
        c = self.__dict__.get("_roles")
        if c and c[0] == n:
            return c[1]
        me, out = self.k.account.id, {}
        with led.lock:
            for q in led.redeemed.values():
                if q.get("from") == reward.RULE_ACCOUNT and q.get("to") == me:
                    role = str((q.get("chip") or {}).get("role") or "relay")
                    out[role] = out.get(role, 0) + q["amount"]
        out = {k: str(v) for k, v in out.items()}   # exact digits: past 2^53 a JSON number loses them in the app
        self._roles = (n, out)
        return out

    def stuck(self, r=None) -> int:
        """Rounds in a row that nobody certified (0 = fine). The newest certificate held here against the round that is
        due now (a round is settled two rounds later): with open rounds and no certificate for STUCK_WARN rounds the
        chip places are away or disagree, and no relay or stake reward is paid anywhere in that time (24.12.2026, task
        9c9d: 106 rounds, 17 hours, nobody noticed). Old open rounds behind a fresh certificate count nothing (they are
        dead, `drop_dead`); a node without open rounds has nothing to wait for."""
        r = self.now() if r is None else r
        with self.lock:
            if not self.open or r < 2:
                return 0
            last = max(self.certs) if self.certs else -1
        return max(0, r - 2 - last)

    def status(self) -> dict:
        r = self.now()
        roles = self.paid_by_role()
        eq = self.equivocations()   # evidence of double commitments / double signatures (task dc24), visible, not judged
        with self.lock:
            # since round 0 (task 909d); paid_out alone holds the last two days (KEEP_ROUNDS)
            total = max(self.paid_total, sum(self.paid_out.values()))
            return {"on": self.on, "round": r, "round_s": self.round_s, "start": self.start,
                    "equivocations": len(eq), "equivocation_list": eq[-EQUIVOCATIONS_SHOWN:],
                    "next_round_in": max(0, int(self.round_start(r + 1) - time.time())) if r >= -1 else None,
                    "settled": self.settled, "relaying": self.relaying(),
                    "closing_list": len(self.beacon.timely(r)) if r >= 0 else 0,
                    "open": sorted(self.open), "certified": len(self.certs), "pending_certs": len(self.pending), "chip_wait": len(self.want_chip),
                    "stuck": self.stuck(r), "stuck_warn": STUCK_WARN,   # rounds nobody certified in a row (task b235)
                    "last_certified": max(self.certs) if self.certs else None,
                    "wage_ticket": self.ticket_amount(), "tickets": len(self.tickets),
                    "reward_round": reward.reward(max(r, 0)),
                    "paid_to_me": total, "paid_to_me_text": str(total), "paid_by_role": roles,
                    "paid_periods": self.paid_periods(),   # reward (place lot) / stake, total · today · week (task 909d, RLock)
                    # the last rounds with what each brought, and by role (confirm = the staking share) as digit strings
                    "paid_fees_by_role": {k: str(v) for k, v in self.paid_fee_roles.items()},   # of paid_by_role: from fees (task e5bb)
                    "last_paid": sorted(({"round": s, "amount": a, "roles": {k: str(v) for k, v in self.paid_out_roles.get(s, {}).items()},
                                          "fee_roles": {k: str(v) for k, v in self.paid_out_fee.get(s, {}).items()}}
                                         for s, a in self.paid_out.items()), key=lambda x: -x["round"])[:10]}
