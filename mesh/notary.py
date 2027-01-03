"""Confirmers with a stake (notaries with a bond): online finality BEFORE acceptance. Layer 4 (ledger) of the core.

owner 14.12.2026 20:34: «When you pay online, it must be confirmed. You must not be able to cheat, it must not happen
in the first place. Offline is trust.» 21:21: «Okay, build it.» This supersedes «no confirmers» (10.12. 05:19)
and «no blockchain» (14.12. 10:43): there are still no blocks and no global order, but there ARE confirmers, and their
word is the only thing that makes an online payment secure.

The idea (FastPay, Baudet/Danezis/Sonnino 2020; Nano representatives): a receipt has its own slot, the number
(payer, counter). Nobody needs an order of all payments, only ONE answer per slot: which version counts.
- STAKE (Pfand): an account locks BYTE of its own balance with a signed statement (`sign_stake`). Locked money cannot be
  spent and does not cover payments. The weight of a confirmer is its stake, nothing else: node ids are free, BYTE are not
  (Sybil). Unlocking takes UNBOND_S (21 days); the stake stays slashable until then.
- COMMITTEE of an epoch (EPOCH_S = 10 minutes): every account whose latest stake statement was made in an EARLIER epoch
  and is not unlocking, minus slashed confirmers. Everyone derives the same committee from the same stake records, so a
  change of the confirmer list takes effect at the next epoch for everyone.
- VOTE: a confirmer signs «slot X holds the version with commitment C» at most once per slot and epoch, and only if the
  receipt is well formed, the payer is not blocked, the slot holds no other version in its list and the payer is covered.
  The confirmer records the version it votes for, so «voted once per slot» and «first version wins» are the same rule.
- CERTIFICATE: votes of confirmers with MORE THAN 2/3 of the committee's weight. Two certificates for two versions of one
  slot would need confirmers with more than 1/3 of the weight voting twice: impossible while the attacker holds less than
  1/3, and every double vote is a self-contained proof against that confirmer (`equivocation`): its stake is slashed
  (locked forever, weight 0 from the next epoch).
- The recipient checks only signatures against the committee it derives itself; three attacker devices on one hotspot,
  or a node surrounded by attacker nodes (eclipse), bring zero weight: no certificate, the payment stays an OFFLINE
  PAYMENT (trust class, owner 14.12. 18:14). Delay, never a false «secure».
- CHECKPOINT: at an epoch boundary the confirmers vote on a digest of the certified state (balance, spent, next number
  per account, stake records). A checkpoint certificate lets every node delete the receipts before it (who paid whom
  disappears, only the state per account stays) and lets a new device start from the checkpoint instead of the whole
  history. Honest limit: a brand-new device cannot check the past; it trusts a checkpoint handed over by an own device or a
  contact (weak subjectivity), see docs/NOTARY.md.
- Startup: while nobody has staked (committee weight 0), the ledger keeps the older rule (K witnesses, mesh/witness.py);
  the first stake switches the network to certificates.
- LIVENESS (task 4616, owner 24.12.2026 21:51 «Ja», docs/REWARD.md §25): in a network whose genesis name carries the tag
  «stake:live» (fairnet.LIVE, the default of every block since 0.112) a statement weighs only while it is FRESH: made at
  most LIVE_EPOCHS (36 epochs = 6 h) before the epoch in question. A holder renews its statement by itself every
  RENEW_EPOCHS (12 epochs = 2 h, same lots, newer `t`; Ledger.renew_stake), so a device that is on stays in, and a lost
  phone or a dead disk leaves the committee six hours later instead of weighing on everybody else for ever (on 24.12. one
  phone held 86.8 % of the stake: phone gone = nothing certified, nobody could unbond for it). Still deterministic from
  the same records; no new message. Without the tag every statement weighs for ever, exactly as before.

Reward: the stakers get 20 % of every round reward by stake (mesh/reward.py STAKE_PERMILLE; owner 15.12.2026 19:47, task
fe48, was 1 % before), the relays 80 % by lots. Staking with 0 is allowed (a statement with amount 0 = taking part
without stake, no vote weight): while nobody has any weight, every taking part account gets the same (`stake_weights`). Votes travel as free control messages (no onion, no invoice):
a fee per vote would make every relay invoice spawn a new invoice (an endless chain of 1-BYTE receipts).

Unit tests: tests/test_notary.py; real nodes: tests/test_notary_nodes.py.
"""
from . import units
from .crypto import canonical, sha, verify

EPOCH_S = 600                            # one epoch = one round of the reward (10 minutes)
UNBOND_S = 21 * 86400                    # 21 days from the unlock statement until the money is free again


@units.on_change
def _rescale():
    """MIN_STAKE follows the unit of the network (units.apply, task 44bc)."""
    global MIN_STAKE
    MIN_STAKE = units.MIN_RECEIPT        # 1.00 BYTE: staking is for everyone (owner: «Staking in der App einfach»)


CERT_EPOCHS_BACK = UNBOND_S // EPOCH_S   # a certificate from the node's OWN saved state may be this old (21 days, as before)
CP_PREFIX = "cp:"                        # slot of a checkpoint vote: «cp:<epoch>»
LOTS_MAX = 200                           # lots in one statement (no cap on the money: owner 15.12. 17:15; only the list length)
LIVE_EPOCHS = 36                         # «stake:live»: a statement weighs for this many epochs (6 h) after its own epoch (task 4616)
RENEW_EPOCHS = LIVE_EPOCHS // 3          # ... and its holder renews it after this many (2 h): three chances before it goes stale
# A certificate from the NETWORK is checked against the committee of its epoch, so it counts only for an epoch at most this
# many epochs back (12 = 2 h at 10-minute epochs; security audit 6373, C1/C8, task 3812). Before, CERT_EPOCHS_BACK (21 days):
# whoever held more than 2/3 of the stake in ANY epoch of three weeks could certify any receipt today with that old epoch,
# so the security of every payment was that of the weakest committee of three weeks. Why 12: one renewal interval of
# «stake:live» (RENEW_EPOCHS), so every statement behind these committees was re-signed by a device that was alive within
# the current renewal period; an honest certificate is collected at payment time and travels within seconds; a node that
# was away longer asks the current committee again (Ledger.unchecked_to_me, node._ask_certs_for_waiting).
CERT_FRESH_EPOCHS = RENEW_EPOCHS


def epoch_of(t) -> int:
    return int(t // EPOCH_S)


# ---------- stake statements ----------
#
# Several stakes side by side (owner 16.12.2026 12:16, task b17c): one statement per account, the newest wins, and it
# carries the account's LOTS: every lock the holder made, each with its own id, amount, time and its own unlock date.
# `amount` = the sum of the active lots (that is the vote weight and the reward weight from the next epoch, as before);
# an unlocking lot keeps its money locked until its own `until` (21 days after ITS unlock), the holder can lock more at any
# time, unlock one lot at a time and drop («collect») lots whose date has passed. A statement without `lots` is the old
# form (one lot named «stake»); the signature covers the lots when there are any.

LOT_LEGACY = "stake"   # the one implicit lot of an old-style statement


def stake_text(s: dict) -> bytes:
    keys = ("network", "account", "amount", "t", "until") + (("lots",) if s.get("lots") else ())
    return b"BYTE-stake|" + canonical({k: s[k] for k in keys})


def lots_of(s: dict) -> list:
    """The lots of a statement: its `lots`, or the one implicit lot of an old-style statement (amount 0 = none)."""
    if not s:
        return []
    if s.get("lots") is not None:
        return [dict(x) for x in s["lots"]]
    return [{"id": LOT_LEGACY, "amount": int(s["amount"]), "t": int(s["t"]), "until": s.get("until")}] if s.get("amount") else []


def free_at(lot: dict, seen_t=None):
    """When the money of an unlocking lot is free HERE: its own date, but never earlier than UNBOND_S after this node first
    saw the lot unlocking (`seen_t`, Ledger.unlock_seen). None for an active lot. Security audit 6373, C4 (task 3812): the
    statement's `t` is the holder's own word; an unlock dated 20 days back freed a double voter's stake in a day, before
    the proof of its double vote could arrive. The holder's own node saw its statement when it signed it (seen_t = t),
    so an honest unlock still takes exactly 21 days; a local rule only (nothing of it enters a checkpoint body)."""
    if lot.get("until") is None:
        return None
    return lot["until"] if seen_t is None else max(int(lot["until"]), int(seen_t) + UNBOND_S)


def lot_state(lot: dict, now, seen_t=None) -> str:
    """active (locked, counts), unlocking (locked until its date), free (the date has passed: the money is spendable).
    `seen_t`: when this node first saw the lot unlocking (free_at)."""
    if lot.get("until") is None:
        return "active"
    return "unlocking" if free_at(lot, seen_t) > now else "free"


def _statement(key, network: str, t: int, lots: list) -> dict:
    active = sum(x["amount"] for x in lots if x["until"] is None)
    pending = [x["until"] for x in lots if x["until"] is not None]
    s = {"network": network, "account": key.id, "amount": int(active), "t": int(t),
         "until": None if active or not pending else max(pending),
         "lots": [{"id": str(x["id"]), "amount": int(x["amount"]), "t": int(x["t"]), "until": None if x["until"] is None else int(x["until"])}
                  for x in lots]}
    if not s["lots"]:
        del s["lots"]
    s["sig"] = key.sign(stake_text(s))
    return s


def sign_stake(key, network: str, amount: int, t: int, until=None) -> dict:
    """Old form (one lot): the holder locks `amount` (until=None) or unlocks it (until = t + UNBOND_S). Kept for the tests
    of 0.39-0.66 and for `take_stake` of statements from older devices."""
    s = {"network": network, "account": key.id, "amount": int(amount), "t": int(t), "until": None if until is None else int(until)}
    s["sig"] = key.sign(stake_text(s))
    return s


def sign_lots(key, network: str, t: int, lots: list) -> dict:
    """The holder's statement with all its lots (see above). Signed with the account key: only the holder can lock or unlock."""
    return _statement(key, network, t, lots)


def check_stake(s, network: str) -> bool:
    """A well-formed, signed statement. Old form: a lock (until None) or an unlock exactly UNBOND_S after the statement,
    never earlier (a shorter `until` would let a confirmer spend its stake before a proof of its double vote arrives).
    With lots: every lot has an id, an amount of at least MIN_STAKE and a time; an unlocking lot's date is at most
    UNBOND_S after this statement; `amount` is the sum of the active lots; `until` is None while a lot is active,
    else the latest lot date. The relation to the PREVIOUS statement of the account (a lot never shortens its date,
    never changes its amount) is checked in Ledger.take_stake."""
    try:
        if not (isinstance(s, dict) and s["network"] == network and type(s["amount"]) is int and s["amount"] >= 0
                and type(s["t"]) is int and s["t"] >= 0 and isinstance(s["account"], str) and len(s["account"]) == 64):
            return False
        lots = s.get("lots")
        if lots is None:
            if not (s["amount"] == 0 or s["amount"] >= MIN_STAKE):
                return False
            if not (s["until"] is None or (type(s["until"]) is int and s["until"] == s["t"] + UNBOND_S)):
                return False
        else:
            if not isinstance(lots, list) or not lots or len(lots) > LOTS_MAX:
                return False
            ids = set()
            for x in lots:
                if not (isinstance(x, dict) and isinstance(x.get("id"), str) and 1 <= len(x["id"]) <= 32
                        and type(x.get("amount")) is int and x["amount"] >= MIN_STAKE and type(x.get("t")) is int and 0 <= x["t"] <= s["t"]
                        and (x.get("until") is None or (type(x["until"]) is int and x["t"] < x["until"] <= s["t"] + UNBOND_S))):
                    return False
                if x["id"] in ids:
                    return False
                ids.add(x["id"])
            active = sum(x["amount"] for x in lots if x["until"] is None)
            pending = [x["until"] for x in lots if x["until"] is not None]
            if s["amount"] != active or s["until"] != (None if active or not pending else max(pending)):
                return False
        return verify(s["account"], stake_text(s), s["sig"])
    except (KeyError, TypeError, ValueError):
        return False


def lots_follow(prev: dict, s: dict) -> bool:
    """May statement `s` follow `prev` (same account)? A lot keeps its amount and its time; an active lot stays active or
    unlocks exactly UNBOND_S after `s`; an unlocking lot keeps its date; a lot disappears only once its date has passed
    (collected); a new lot is a fresh lock (no date). Without `prev` nothing can be checked (True)."""
    if not prev:
        return True
    old = {x["id"]: x for x in lots_of(prev)}
    new = {x["id"]: x for x in lots_of(s)}
    for lid, x in new.items():
        o = old.get(lid)
        if o is None:
            if x["until"] is not None:
                return False
            continue
        if x["amount"] != o["amount"] or (x["t"] != o["t"] and lid != LOT_LEGACY):   # the implicit lot moves with its statement
            return False
        if o["until"] is None:
            if x["until"] is not None and x["until"] != s["t"] + UNBOND_S:
                return False
        elif x["until"] != o["until"]:
            return False
    for lid, o in old.items():
        if lid not in new and (o["until"] is None or o["until"] > s["t"]):
            return False
    return True


def latest_before(records: list, epoch: int):
    """The newest statement of an account made in an epoch BEFORE `epoch` (records sorted by t)."""
    best = None
    for s in records:
        if epoch_of(s["t"]) < epoch:
            best = s
    return best


def fresh(s: dict, epoch: int, live) -> bool:
    """«stake:live»: does statement `s` still weigh in `epoch`? `live` = LIVE_EPOCHS of such a network, None = every
    statement weighs for ever (a network without the tag). A statement of epoch e0 counts in e0+1 ... e0+live."""
    return live is None or int(epoch) - epoch_of(s["t"]) <= int(live)


def locked_amount(records: list, slashed: bool, now, seen: dict | None = None) -> int:
    """What the newest statement locks right now: every active lot plus every unlocking lot whose date has not passed;
    everything forever when slashed. `seen` = {lot id: [first seen unlocking here, amount]} (Ledger.unlock_seen, audit
    6373 C4, task 3812): an unlocking lot stays locked until free_at, and a lot the holder already dropped from its
    statement («collected» at its own date) still counts here until that date, else collecting would free it early."""
    lots = lots_of(records[-1]) if records else []
    seen = seen or {}
    if slashed and records:
        return sum(x["amount"] for x in lots) + sum(a for lid, (_t, a) in seen.items() if lid not in {x["id"] for x in lots})
    total = 0
    for x in lots:
        st = seen.get(x["id"])
        if x["until"] is None or free_at(x, st[0] if st else None) > now:
            total += x["amount"]
    held = {x["id"] for x in lots}
    for lid, (t0, amount) in seen.items():
        if lid not in held and int(t0) + UNBOND_S > now:
            total += amount
    return total


def build_committee(network: str, epoch: int, stakes: dict, slashes: dict, live=None) -> "Committee":
    """stakes = {account: [statements sorted by t]}, slashes = {account: equivocation proof}. Deterministic for everyone
    who holds the same records: the confirmer list of an epoch is fixed by statements of earlier epochs. `live` =
    LIVE_EPOCHS in a «stake:live» network (a stale statement weighs nothing, `fresh`), None = for ever."""
    weights = {}
    for acc, recs in stakes.items():
        p = slashes.get(acc)
        if p is not None and p["epoch"] < epoch:
            continue
        s = latest_before(recs, epoch)
        if s is not None and s["until"] is None and s["amount"] >= MIN_STAKE and fresh(s, epoch, live):
            weights[acc] = s["amount"]
    return Committee(network, epoch, weights)


def stake_weights(epoch: int, stakes: dict, slashes: dict, live=None) -> dict:
    """The stakers taking part in the round reward of an epoch: {account: locked stake}, stake 0 included (taking part
    without stake, owner 15.12.2026 19:47). Same records as the committee (statements of earlier epochs, locked, not
    slashed, fresh in a «stake:live» network); the committee itself keeps only stakes of at least MIN_STAKE."""
    out = {}
    for acc, recs in stakes.items():
        p = slashes.get(acc)
        if p is not None and p["epoch"] < epoch:
            continue
        s = latest_before(recs, epoch)
        if s is not None and s["until"] is None and fresh(s, epoch, live):
            out[acc] = s["amount"]
    return out


class Committee:
    """Confirmers of one epoch with their weight in BYTE units. Threshold: more than 2/3 of the total weight."""

    def __init__(self, network: str, epoch: int, weights: dict):
        self.network, self.epoch = network, int(epoch)
        self.weights = {n: w for n, w in weights.items() if type(w) is int and w > 0}
        self.total = sum(self.weights.values())
        self.threshold = self.total * 2 // 3 + 1

    @property
    def active(self) -> bool:
        return self.total > 0

    def weight(self, notaries) -> int:
        return sum(self.weights.get(n, 0) for n in set(notaries))

    def share(self, notary) -> float:
        return self.weights.get(notary, 0) / self.total if self.total else 0.0

    def largest(self) -> float:
        """The largest single share: the honest number the app shows (secure against one actor only below 1/3)."""
        return max(self.weights.values()) / self.total if self.total else 0.0

    def state(self) -> dict:
        return {"epoch": self.epoch, "n": len(self.weights), "total": self.total, "threshold": self.threshold,
                "active": self.active, "largest_share": round(self.largest(), 4)}


# ---------- votes ----------

def vote_text(v: dict) -> bytes:
    return b"BYTE-vote|" + canonical({k: v[k] for k in ("network", "epoch", "notary", "rid", "commitment")})


def sign_vote(key, network: str, epoch: int, rid: str, commitment: str) -> dict:
    v = {"network": network, "epoch": int(epoch), "notary": key.id, "rid": rid, "commitment": commitment}
    v["sig"] = key.sign(vote_text(v))
    return v


def check_vote(v, committee: Committee, rid: str, commitment: str) -> bool:
    try:
        return (isinstance(v, dict) and v["network"] == committee.network and v["epoch"] == committee.epoch
                and v["notary"] in committee.weights and v["rid"] == rid and v["commitment"] == commitment
                and verify(v["notary"], vote_text(v), v["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


def well_formed_vote(v, network: str) -> bool:
    """Shape and signature only (for the equivocation proof and for forwarding): no committee needed."""
    try:
        return (isinstance(v, dict) and v["network"] == network and type(v["epoch"]) is int and isinstance(v["rid"], str)
                and len(v["rid"]) <= 80 and isinstance(v["commitment"], str) and len(v["commitment"]) == 64
                and isinstance(v["notary"], str) and len(v["notary"]) == 64 and verify(v["notary"], vote_text(v), v["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


# ---------- certificates (receipts and checkpoints) ----------

def cp_rid(epoch: int) -> str:
    return f"{CP_PREFIX}{int(epoch)}"


def cp_commitment(body: dict) -> str:
    return sha(b"BYTE-checkpoint", canonical(body)).hex()


def subject(cert) -> tuple:
    """(rid, commitment) a certificate speaks about, or None. Needs balance.receipt_id/commitment for receipts; imported
    lazily (balance imports this module)."""
    if not isinstance(cert, dict):
        return None
    if isinstance(cert.get("receipt"), dict):
        from .balance import commitment as rc, receipt_id
        try:
            return receipt_id(cert["receipt"]), rc(cert["receipt"])
        except (KeyError, TypeError, ValueError):
            return None
    if isinstance(cert.get("checkpoint"), dict):
        try:
            return cp_rid(cert["checkpoint"]["epoch"]), cp_commitment(cert["checkpoint"])
        except (KeyError, TypeError, ValueError):
            return None
    if isinstance(cert.get("round"), dict):   # round certificate: the inputs of one round's reward (mesh/rounds.py, audit K4)
        try:
            slot = cert.get("slot")
            if slot is not None and not isinstance(slot, str):
                return None
            return round_rid(cert["round"]["round"], slot), round_commitment(cert["round"])
        except (KeyError, TypeError, ValueError):
            return None
    return None


ROUND_PREFIX = "rc:"                     # slot of a round-close vote: «rc:<round>» (0.99 and older), «rc:<round>/<slot>» since task gp7
PRE_PREFIX = "rp:"                       # a PREVOTE («I can verify this body», not binding): «rp:<round>/<slot>» (task gp7)


def round_rid(r: int, slot=None) -> str:
    """The subject of a binding round vote. Since task gp7 (after generalprobe 6, the release after 0.99) a vote names the proposer SLOT it was
    given in (mesh/rounds.py: lap and proposer place), so a place may vote again in a later slot once more than
    two thirds of the places showed that they can verify another body (the lock rule of mesh/rounds.py); a certificate
    counts only votes of one slot. Without a slot: the form of 0.99 and older (kept for the archived certificates)."""
    return f"{ROUND_PREFIX}{int(r)}" if slot is None else f"{ROUND_PREFIX}{int(r)}/{slot}"


def round_pre_rid(r: int, slot: str) -> str:
    return f"{PRE_PREFIX}{int(r)}/{slot}"


def round_commitment(body: dict) -> str:
    return sha(b"BYTE-round", canonical(body)).hex()


MIN_PLACES = 2   # task 0242 (31.12.2026): the fewest DISTINCT attested chip places a node must know before anything is final
#                  here: a round certificate (rounds.PlaceCommittee), a checkpoint vote (balance.Ledger.vote_checkpoint) or a
#                  checkpoint certificate with places (CheckpointCommittee). One device never fixes a state, however much it
#                  holds (docs/REWARD.md §30 and §39): with one remembered place the threshold ceil(2n/3) was 1 of 1, and a
#                  phone that had never linked to anybody minted every open round alone and froze itself with a lone
#                  checkpoint on 31.12.2026 (task ae51). A network starts with its first two places revealing in one round.


class CheckpointCommittee(Committee):
    """The confirmers of a CHECKPOINT (task fed9, 26.12.2026, after the split of 25.12.): the stakers of the epoch with
    their weight (as before: more than 2/3 of the stake) AND at least two thirds of the chip places the node REMEMBERS
    (`placed` {account: place}: every place seen revealing with its chip in the last rounds.PLACE_MEMORY rounds, one day;
    ceil(2n/3) distinct places, rounds.PlaceCommittee). A vote counts for both when its account holds a place; a place
    without stake may vote too (it is in `weights` with 0). Fewer than MIN_PLACES remembered places (task 0242): `lone`,
    no vote is given from here (Ledger.vote_checkpoint) and no certificate collected (Node._checkpoint_round); with ONE
    remembered place `weight` is 0 for every set of votes (the threshold «1 of 1» let an island checkpoint alone on
    31.12.2026); with none the stake alone decides what this node ACCEPTS, as before (item 4 of §30: a brand-new node
    takes its first checkpoint on trust anyway). Why: on 25.12.2026 phone A, cut off for a few hours, held
    96 % of the stake IN ITS OWN VIEW (the PC's new stake statement was covered only by rewards phone A had not seen)
    and certified a checkpoint alone, with the money it had minted alone inside; back in the network it kept doing so
    (epoch 2997066 at 00:01, «certified by 1 confirmers») while the PC never passed it (phone A weighed 42 % there). Two
    ledgers for good, every round body refused as «stakes» since round 449, nobody paid. The stake is the weight; the
    places remembered are the quorum of DEVICES that must be back before anything is final: an island of one device
    never fixes a state, however much it holds. No places remembered (a brand-new node, a network before its first
    reveal): the stake alone, as before."""

    def __init__(self, stake: Committee, placed: dict | None = None):
        self.network, self.epoch = stake.network, stake.epoch
        self.stake_weights = dict(stake.weights)
        self.placed = {a: p for a, p in (placed or {}).items() if isinstance(a, str) and isinstance(p, str) and p}
        self.weights = dict(self.stake_weights)
        for a in self.placed:
            self.weights.setdefault(a, 0)
        self.total = stake.total
        self.threshold = stake.threshold
        self.places_total = len(set(self.placed.values()))
        self.places_threshold = (self.places_total * 2 + 2) // 3
        self.lone = self.places_total < MIN_PLACES   # task 0242: this node knows too few devices to fix a state

    def places(self, notaries) -> int:
        return len({self.placed[n] for n in set(notaries) if n in self.placed})

    def weight(self, notaries) -> int:
        """The stake behind these votes, or 0 when fewer than two thirds of the remembered places are among them: the
        threshold test of make_cert/check_cert then fails on the places, whatever the stake says."""
        ns = set(notaries)
        if self.places_total and (self.places_total < MIN_PLACES or self.places(ns) < self.places_threshold):
            return 0   # one remembered place: nothing passes here (task 0242); none: the stake alone (§30 item 4)
        return sum(self.stake_weights.get(n, 0) for n in ns)

    @property
    def active(self) -> bool:
        return self.total > 0


def make_cert(body: dict, kind: str, votes: list, committee: Committee, slot=None):
    """A certificate {kind: body, epoch, votes} from the valid votes, or None while their weight is below the committee's
    threshold (more than 2/3 of the stake; at least two thirds of the chip places, rounds.PlaceCommittee).
    kind = «receipt», «checkpoint» or «round»; a round certificate since task gp7 carries the proposer `slot` its votes name."""
    cert = {kind: body, "epoch": committee.epoch}
    if slot is not None:
        cert["slot"] = str(slot)
    s = subject(cert)
    if s is None:
        return None
    good = {}
    for v in votes:
        if v and check_vote(v, committee, s[0], s[1]):
            good[v["notary"]] = v
    if committee.weight(good) < committee.threshold:
        return None
    cert["votes"] = sorted(good.values(), key=lambda v: v["notary"])
    return cert


def check_cert(cert, committee: Committee) -> bool:
    """What the RECIPIENT checks before it calls a payment secure: votes of distinct committee confirmers for exactly this
    subject, more than 2/3 of the weight. Ids outside the committee count nothing, a confirmer counts once."""
    if not isinstance(cert, dict) or cert.get("epoch") != committee.epoch or not isinstance(cert.get("votes"), list):
        return False
    s = subject(cert)
    if s is None:
        return False
    good = {v["notary"] for v in cert["votes"][:4096] if check_vote(v, committee, s[0], s[1])}
    return committee.weight(good) >= committee.threshold


def cert_weight(cert, committee: Committee) -> int:
    s = subject(cert)
    if s is None or not isinstance(cert.get("votes"), list):
        return 0
    return committee.weight(v["notary"] for v in cert["votes"] if check_vote(v, committee, s[0], s[1]))


# ---------- equivocation: the proof against a double-voting confirmer ----------

def equivocation(a: dict, b: dict, network: str):
    """Two votes of one confirmer for two versions of one slot in one epoch: a self-contained proof (its stake is gone)."""
    try:
        if not (a["notary"] == b["notary"] and a["rid"] == b["rid"] and a["epoch"] == b["epoch"] and a["commitment"] != b["commitment"]):
            return None
    except (KeyError, TypeError):
        return None
    if well_formed_vote(a, network) and well_formed_vote(b, network):
        return {"network": network, "notary": a["notary"], "epoch": a["epoch"], "votes": sorted([a, b], key=lambda v: v["commitment"])}
    return None


def check_equivocation(p, network: str) -> bool:
    try:
        a, b = p["votes"]
        return (p["network"] == network and p["notary"] == a["notary"] and p["epoch"] == a["epoch"]
                and equivocation(a, b, network) is not None)
    except (KeyError, TypeError, ValueError):
        return False
