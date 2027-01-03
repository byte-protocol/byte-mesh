"""Balance after the BYTE core (byte/src/balance.rs, vault.rs, node.rs section 4a), rebuilt in Python for the
devices without Rust (Termux, Laptop, PC).

- Genesis: a one-time key signs the allocation and is then discarded.
- Receipt {network, from, to, amount, counter, reference, chip, sig}: the account key is separate from the node key.
  `amount` is a whole number of units (mesh/units.py, owner 14.12.2026; since task 44bc the unit is a rule of the network:
  1 BYTE = 10^8 units in a block with «units:8» in its name, 100 before; Ledger.__init__ applies the block's rule).
  Smallest receipt: MIN_RECEIPT = 1.00 BYTE (dust guard); smaller ones are refused as malformed, also from the network.
- Single acceptance rule: offline only with a chip credential; without a chip only once the recipient is online and
  the list of redeemed receipts covers the payer (balance per account). The one chip credential that exists: the PC's
  TPM (mesh/tpmchip.py, docs/TPM-PURSE.md). An account bound to a TPM counter pays only with a TPM proof per number,
  and a recipient accepts it offline once the payer's whole history since the binding came along and covers it.
- List of redeemed receipts: exchanged on every connection and after every new receipt (gossip); the same number
  (payer, counter) counts only once, the version heard first wins.
- Fraud proofs (mesh/fraud.py, 14.12.): two different receipts with the same number are a proof. The ledger builds it
  the moment it sees the second version (gossip, payment, or a neighbour's vouch), keeps it, hands it to the node for
  spreading, and blocks the key: nothing of that key is accepted or absorbed any more, neither version of the disputed
  number either. What was recorded before the proof stays recorded (first heard wins, as before).
- Witnesses (mesh/witness.py, 14.12.): a receipt without a chip is accepted only when the node is online = it heard fresh
  signed list heads from at least K distinct nodes (not a ping). Neighbours asked afterwards countersign the receipt
  («same»), the countersignatures are kept per receipt (`vouches`), and a neighbour that holds another version answers
  «conflict» with it, which becomes a fraud proof here.
- A proof counts here only for an account this list knows as funded (it received money): a key that never held anything
  can sign two receipts of one number as well, and a flood of such pairs would otherwise fill the bounded proof store
  (PROOFS_MAX) for nothing. The store never «fails closed»: a full store keeps what it has and stays usable (a draft that
  stopped every payment at 1024 proofs was a cheap way to switch the whole network off).
- Confirmers with a stake (mesh/notary.py, owner 14.12. 20:34 / 21:21): once anybody has staked, a receipt without a chip
  is SECURE only with a CERTIFICATE (votes of confirmers holding more than 2/3 of the stake, one vote per slot). Staked money
  is locked (`locked`, not available, not covering), the committee of an epoch is derived here from the stake records
  (`committee`), a confirmer votes with `vote_for` (and records the version it votes for), certificates are kept per
  receipt (`certs`) and a checkpoint certificate deletes the receipts before it (`adopt_checkpoint`).
"""
import json
import os
import re
import threading
import time
from copy import deepcopy

from . import fraud
from . import notary
from . import reward
from . import tpmchip
from . import tpmproof
from .crypto import SigningKey, canonical, sha, verify
from .link import FRAME_MAX
from . import units
from .units import fmt as fmt_units

WAITING_MAX = 1000
LIST_MAX = 4096
CERTS_MAX = 65536      # certificates kept (a checkpoint deletes the ones before it; above this the oldest go)
# A checkpoint body is NEVER cut (security audit 6373, A3, task 3812: `accounts` was sliced at 100,000 sorted entries, so
# from the 100,001st account on the balances of the last accounts vanished deterministically on every node, a silent cap
# against the owner's rule «no caps»). The body travels in one frame (link.FRAME_MAX), so above this size the ledger
# REFUSES to build a body (checkpoint_body returns None, cp_refused says why) instead of dropping accounts; paging the body
# is the follow-up (docs/NOTARY.md «Honest limits»). CP_ACCOUNTS_WARN is a status threshold only, nothing is cut at it.
CP_BODY_BYTES_MAX = FRAME_MAX * 3 // 4   # 3 MB of body: the votes and the frame header fit into the rest
CP_ACCOUNTS_WARN = 20000
STAKE_WAIT_PER_ACCOUNT = 8   # parked statements of ONE account kept (= the history an account keeps, take_stake), oldest first
STAKE_WAIT_MAX = 4096  # statements parked for their money (take_stake); a parked statement of an unfunded key makes room first
VOUCH_MAX = 4096       # receipts with countersignatures kept (the newest; a receipt keeps at most VOUCHERS_MAX of them)
VOUCHERS_MAX = 16
RULE_DAY_KEEP = 3 * 144   # rounds of the relay-wage table: three days of rounds (3 x reward.DAY_ROUNDS: 432 at 600 s, 258 at 1000 s;
                          # the name price reads one day, mesh/nameprice.DAY_ROUNDS — the ledger is a core layer and must not import that service)


@units.on_change
def _rescale_day_keep():
    global RULE_DAY_KEEP
    RULE_DAY_KEEP = 3 * reward.DAY_ROUNDS
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")


SECURE, OFFLINE = "secure", "offline"   # the two classes of a payment (owner 14.12.2026 18:14)
UNIT = "BYTE"


def _whole(x) -> bool:
    """A real whole number: JSON true/false are ints in Python, floats are not amounts."""
    return type(x) is int


def valid_account(a) -> bool:
    return isinstance(a, str) and _HEX64.fullmatch(a) is not None


class Rejected(Exception):
    def __init__(self, reason, text):
        super().__init__(text)
        self.reason = reason   # offline | duplicate | replay | signature | network | recipient | coverage | format | fraud | rule | sync


# Ledger rules a later version can switch on without a new network (release checklist R15, docs/UPDATE-OPEN.md section 6):
# name -> check(ledger, receipt) that returns a reason text when the receipt breaks the rule and None when it keeps it.
# A rule is in force on THIS ledger only from the epoch the confirmers switched it on (Ledger.rules_on, which the node sets
# from versions.active_rules: more than 2/3 of the stake signalled it). A node whose version does not carry the name never
# applies it and stays on the old rules: the split is visible, never forced. Which epoch decides: the certificate's epoch
# for a certified receipt (the same for everyone), the vote's epoch for a confirmer's vote, the node's own epoch for a
# plain receipt from gossip. Empty in this version: no rule is waiting (versions.KNOWN_RULES names the same keys).
LATER_RULES = {}


def receipt_text(q: dict) -> bytes:
    fields = {k: q[k] for k in ("network", "from", "to", "amount", "counter", "reference", "chip")}
    return b"BYTE-receipt|" + canonical(fields)


def sign_receipt(k: SigningKey, network, to, amount, counter, reference="", chip=None) -> dict:
    q = {"network": network, "from": k.id, "to": to, "amount": int(amount), "counter": int(counter),
         "reference": reference, "chip": chip}
    q["sig"] = k.sign(receipt_text(q))
    return q


def receipt_id(q: dict) -> str:
    return f"{q['from']}:{q['counter']}"


def fingerprint(q: dict) -> str:
    return sha(receipt_text(q)).hex()[:16]


def commitment(q: dict) -> str:
    """Full receipt hash for security statements; the short fingerprint remains a display identifier."""
    return sha(receipt_text(q)).hex()


def create_genesis(name: str, allocation: list) -> dict:
    """allocation = [[account, amount], ...]. The one-time key never leaves the function."""
    once = SigningKey()
    network = sha(b"BYTE-network", name.encode(), bytes.fromhex(once.id)).hex()
    alloc = [sign_receipt(once, network, to, b, i) for i, (to, b) in enumerate(allocation)]
    return {"name": name, "issuer": once.id, "network": network, "allocation": alloc}


def check_genesis(g: dict):
    if sha(b"BYTE-network", g["name"].encode(), bytes.fromhex(g["issuer"])).hex() != g["network"]:
        raise Rejected("network", "Genesis: network ID does not match")
    for q in g["allocation"]:
        if q["from"] != g["issuer"] or q["network"] != g["network"] or not verify(q["from"], receipt_text(q), q["sig"]):
            raise Rejected("signature", "Genesis: invalid allocation")


def _journal_lines(path):
    """(header, [ops]) of one journal file; a half-written last line (crash while appending) is skipped."""
    ops = []
    with open(path) as f:
        head = json.loads(f.readline() or "{}")
        for line in f:
            try:
                ops.append(json.loads(line))
            except ValueError:
                continue
    return (head if isinstance(head, dict) else {}), ops


def _page_order(entries: list) -> list:
    """The order in which a page is tried. The sender's order is kept (a neighbour's pages come in record order, see
    `Ledger.pages`: a receipt after the ones that covered it), and only each payer's OWN receipts are put in number order
    (a TPM purse's receipt is covered once its earlier ones are counted). Before (release watch run 2, 28.12.2026) the
    whole page was sorted by number ACROSS payers, which destroyed the record order: a late receipt of one payer could
    be tried, and take that payer's cover, before an earlier, larger one of the same payer was covered by income that
    stood later in the page; with 80 random payments 22 of 60 fresh nodes ended with receipts missing after one delivery
    of one neighbour's pages, and a neighbour never repeats a page (pages(after=...)). Now 0 of 60
    (tests/test_money_properties.py, test_7)."""
    def number(q):
        return q["counter"] if isinstance(q, dict) and _whole(q.get("counter")) else 0
    def payer(q):
        # only a string can be a payer; a malformed entry (a dict or a list as "from", fuzzing 29.12.2026) must never
        # abort the whole page with a TypeError: _check_format refuses it alone later
        p = q.get("from") if isinstance(q, dict) else None
        return p if isinstance(p, str) else None
    by_payer = {}
    for q in entries:
        by_payer.setdefault(payer(q), []).append(q)
    queues = {p: iter(sorted(qs, key=number)) for p, qs in by_payer.items()}
    return [next(queues[payer(q)]) for q in entries]


def load_state(data_dir: str):
    """The saved ledger state of a node: snapshot ledger.json plus its journal ledger-<gen>.journal and the journals that
    follow it (a fold started a new generation whose snapshot was not written yet: header «prev»), task ada7,
    node.save_ledger. Journals of other generations (an older snapshot restored, a crash before the new journal) are
    ignored."""
    sp = os.path.join(data_dir, "ledger.json")
    if not os.path.exists(sp):
        return None
    with open(sp) as f:
        state = json.load(f)
    if not isinstance(state, dict) or not state.get("journal"):
        return state
    heads = {}
    for name in os.listdir(data_dir):
        if name.startswith("ledger-") and name.endswith(".journal"):
            try:
                heads[name] = _journal_lines(os.path.join(data_dir, name))
            except (OSError, ValueError):
                continue
    ops, gen, seen = [], state["journal"], set()
    while gen and gen not in seen:
        seen.add(gen)
        cur = [hv for hv in heads.values() if hv[0].get("gen") == gen]
        if not cur:
            break
        ops.extend(cur[0][1])
        nxt = [hv[0].get("gen") for hv in heads.values() if hv[0].get("prev") == gen]
        gen = nxt[0] if nxt else None
    return Ledger.replay(state, ops) if ops else state



def share_of(w, total) -> float:
    """w / total with four significant digits (0.1303, 0.0001234, 1.5e-14); 0.0 only when w or total is 0 (task 3527)."""
    w, total = int(w or 0), int(total or 0)
    if w <= 0 or total <= 0:
        return 0.0
    return float(f"{w / total:.4g}")


class Ledger:
    """List of redeemed receipts with a balance per account (coverage in O(1)), own vault, waiting slot."""

    def __init__(self, genesis: dict, account: SigningKey, state: dict | None = None, bindings: dict | None = None,
                 chip=None):
        check_genesis(genesis)
        units.apply(genesis)   # the unit of THIS network («units:8» in the name = eight decimals, else two; task 44bc)
        self.g, self.network, self.k = genesis, genesis["network"], account
        self.lock = threading.RLock()
        # accounts bound to a TPM counter (mesh/roots/tpm_purses.json) and the signer of my own, if mine is bound
        self.bound = tpmchip.load_bindings(self.network) if bindings is None else bindings
        self.chip = chip if self.k.id in self.bound else None
        if self.chip is not None and getattr(self.chip, "index", 0) is None:     # the helper signs with my counter
            self.chip.index = int.from_bytes(self.bound[self.k.id]["counter_public"][:4], "big")
        self.chip_out = {}        # bound account -> total of its TPM receipts I know (numbers >= v0)
        # money a TPM purse may spend OFFLINE here: only from receipts that cannot be a hidden double spend themselves
        # (genesis, my own, ones I accepted online myself, and TPM receipts with their whole history covered the same way)
        self.final_in = {}
        # Two classes of a payment (owner 14.12.2026 18:14): SECURE = checked online (K witnesses) / my own / genesis /
        # a chip receipt with its history covered; everything else is an OFFLINE PAYMENT (unconfirmed): it is in the list
        # (balance) but not available (available) until the online check, and it is never spent on.
        self.final_ids = set()    # receipt ids that count as secure here
        self.waiting_t = {}       # receipt id -> when it entered the waiting slot (display only, not saved)
        self.checked = {x for x in (state or {}).get("checked", []) if isinstance(x, str)}
        self.redeemed = {}      # receipt id -> receipt (first version heard)
        self.incoming, self.outgoing = {}, {}   # account -> total received / spent (known list)
        self.waiting = []
        self.counter = 0          # own vault counter
        self.discarded = 0
        self.proofs = {}          # "account:counter" -> fraud proof (mesh/fraud.py), checked
        self.proofs_dropped = 0   # proofs not kept because the store was full (status only, never stops anything)
        self.blocked = {}         # account -> id of the proof that blocked it
        self.fresh_proofs = []    # proofs made or learned here that the node has not spread yet (take_fresh_proofs)
        self.vouches = {}         # receipt id -> {node id: 1}: neighbours that countersigned «I hold the same version»
        self._cert_w = {}         # receipt id -> (certificate, weight): cert_info without re-checking every vote
        self.vouchable = {}       # receipt ids that may still want countersignatures (vouch_items; memory only, task ada7)
        # Confirmers with a stake (mesh/notary.py): stake statements per account (sorted by t), slashed confirmers
        # (equivocation proofs), certificates per receipt, my own checkpoint votes (never two digests for one epoch),
        # the adopted checkpoint (receipts before it are deleted) and the account state it fixed.
        self.stakes = {}          # account -> [statements sorted by t]
        self.slashes = {}         # account -> equivocation proof
        self.certs = {}           # receipt id -> certificate (checked against the committee of its epoch)
        self.cert_in = {}         # account -> units of certified receipts to it that are not final here (stake cover, audit 6373 C5)
        # account -> {lot id: [when this node first saw the lot unlocking, amount]}: the unbonding clock of THIS node
        # (notary.free_at, audit 6373 C4, task 3812); saved with the state (journal op «n»), a local acceptance rule only
        self.unlock_seen = {}
        self.cp_refused = None    # (epoch, reason) of the last checkpoint body this node refused to build (audit 6373 A3)
        self.fresh_certs = []     # certificates made or learned here that the node has not spread yet
        self.new_slashes = []     # equivocation proofs found here (two certificates, one slot) the node has not spread yet
        self.cp_voted = {}        # «cp:<epoch>» -> digest I voted for
        self.voted = {}           # «<receipt id>@<epoch>» -> commitment I voted for: one vote per slot per epoch (task dc24)
        self.cp_bodies = {}       # «cp:<epoch>» -> the body of that digest (memory only; the round builds its certificate on it)
        self.checkpoint = None    # the adopted checkpoint certificate
        self.base = {}            # account -> [incoming, outgoing, next counter] fixed by the checkpoint
        self._committees = {}     # epoch -> Committee (cache, dropped when a stake record or slash arrives)
        self.rules_on = {}        # rule name -> first epoch it applies here (LATER_RULES; the node sets it, never the state)
        self.places_hook = None   # task fed9: () -> {account: chip place} remembered by the node (rounds.remembered_places); None = stake alone
        self.stake_wait = {}      # (account, t) -> stake statement whose money has not arrived here yet (task da90)
        # release watch run 26: a text while this account was restored from its words and no neighbour has delivered its
        # records and pages yet (the node sets and clears it, node._restore_gate_*): nothing is signed from the account
        # meanwhile, no payment, no stake. Without it a fresh device saw its staked money as available, paid, and never
        # got its own stake back (tests/test_recovery_stake.py test 4). None = open, the normal case.
        self.sync_gate = None
        self.clock = time.time    # tests move time
        # Journal (task ada7): every change to what state() saves is also logged here, so the node appends a few lines
        # per new receipt instead of rewriting the whole ledger (measured 15.12.: the recipient spent most of its time in
        # save_ledger, tasks 6d03 and ada7). None while the constructor rebuilds the saved state (nothing new to log).
        self.log = None
        self.log_full = False     # a change the journal cannot express (a checkpoint rebuilt the list): write a snapshot
        # round -> units the rule minted in that round (reward.is_mint): never more than reward.reward(round) (task 85c1)
        self.minted_round = {}
        # round -> {account: units} the rule paid to relay places (roles relay and start): the basis of the name price
        # (node._relay_wage, mesh/nameprice.py). Kept apart from the list because a checkpoint prunes the rule receipts
        # of every settled round (audit dc24: the day's wage was gone after the first checkpoint, the price jumped to
        # the whole pot on checkpointing nodes and the confirmers disagreed on the fee); saved with the state.
        self.rule_day = {}
        for q in genesis["allocation"]:
            self._record(q)
        st = state or {}
        for r, d in (st.get("rule_day") or {}).items():
            if str(r).isdigit() and isinstance(d, dict):
                self.rule_day[int(r)] = {a: int(u) for a, u in d.items() if isinstance(a, str) and _whole(u)}
        for acc, lots in (st.get("unlock_seen") or {}).items():   # before the statements: what was seen when (task 3812)
            if valid_account(acc) and isinstance(lots, dict):
                self.unlock_seen[acc] = {lid: [int(v[0]), int(v[1])] for lid, v in lots.items()
                                         if isinstance(lid, str) and isinstance(v, list) and len(v) == 2 and _whole(v[0]) and _whole(v[1])}
        for s in sorted((x for x in st.get("stakes", []) if isinstance(x, dict)), key=lambda x: x.get("t", 0)):
            self.take_stake(s, check_cover=False)
        for p in st.get("slashes", []):
            self.take_slash(p)
        checked = set(self.checked)
        if isinstance(st.get("checkpoint"), dict):
            self.adopt_checkpoint(st["checkpoint"], trusted=True)
        # the saved checkpoint is adopted before the saved receipts come back: its pruning of the checked list (to the
        # receipts present then = none) must not forget which of them were checked (task 27a7: every restart after the
        # first checkpoint turned checked payments into «offline payments» again); pruned to the list below
        self.checked = checked
        self.cp_voted = {k: v for k, v in st.get("cp_voted", {}).items() if isinstance(k, str) and isinstance(v, str)}
        self.voted = {k: v for k, v in (st.get("voted") or {}).items() if isinstance(k, str) and isinstance(v, str)}
        self._absorb(list(st.get("redeemed", [])), passes=64, own_state=True)
        self.checked = {rid for rid in self.checked if rid in self.redeemed}
        for c in st.get("certs", []):
            self.take_cert(c, own_state=True)   # my own saved state: the 21-day window, not the network's (audit 6373 C1)
        self.fresh_certs = []
        if self.checkpoint is not None:
            # saved statements against the saved base + list (see _recheck_stakes), AFTER the saved certificates are back:
            # up to 0.150 this ran before them, so a statement covered by certified money (cert_in, audit C5) was parked at
            # every restart and came back only with the next retry, and the node's `stakes` for the open rounds differed
            # from its neighbours' until then (30.12.2026, task 532c). The retry admits what the recheck of an earlier
            # start may have parked (stake_wait is not saved, but a parked statement is in the saved list as well).
            self._recheck_stakes()
            self.retry_stakes()
        # Preserve the historical first version and its accounting across restart. A proof freezes future use;
        # it must not silently reverse already recorded credits/debits (or their descendants).
        self.take_proofs(list((state or {}).get("proofs", [])))
        for a, pid in ((state or {}).get("blocked") or {}).items():   # blocked with the proof body dropped (store full)
            if valid_account(a) and isinstance(pid, str):
                self.blocked.setdefault(a, pid)
        self.fresh_proofs = []    # what was saved was spread before; a new link gets the whole set (node._new_link)
        for rid, who in list((state or {}).get("vouches", {}).items())[-VOUCH_MAX:]:
            if isinstance(rid, str) and isinstance(who, dict) and rid in self.redeemed:
                for w, answer in list(who.items())[:VOUCHERS_MAX]:
                    self.add_vouch(rid, w, answer)
        self.counter = max(self.counter, (state or {}).get("counter", 0))
        if self.k.id in self.bound:
            self.counter = max(self.counter, self.bound[self.k.id]["v0"])
        self.waiting = [q for q in (state or {}).get("waiting", [])[:WAITING_MAX]
                        if self._well_formed(q) and q["from"] not in self.blocked]
        for rid in self.final_ids:
            self._vouchable(self.redeemed.get(rid))
        self.log = []

    def _vouchable(self, q):
        """A secure receipt to me without a chip: a candidate for countersignatures (vouch_items filters the rest)."""
        if q is not None and q["to"] == self.k.id and q["from"] != self.g["issuer"] and q["chip"] is None:
            self.vouchable[receipt_id(q)] = None
            if len(self.vouchable) > VOUCH_MAX:
                del self.vouchable[next(iter(self.vouchable))]

    def _j(self, *op):
        if self.log is not None:
            self.log.append(op)

    def take_log(self) -> tuple:
        """(changes since the last call, whether a full snapshot is needed): node.save_ledger appends them to the journal."""
        with self.lock:
            ops, full = self.log or [], self.log_full
            self.log, self.log_full = [], False
            return ops, full

    # --- Vault (software, no chip) ---
    def balance(self, account=None) -> int:
        account = account or self.k.id
        with self.lock:
            return self.incoming.get(account, 0) - self._spent(account)

    def available(self, account=None) -> int:
        """SECURE balance: only money that cannot itself be a hidden double spend (genesis, my own receipts, receipts checked
        online here, chip receipts with their history covered) minus everything spent. This is what the app shows and what
        `pay` may spend (owner 14.12. 18:14: an offline payment never counts as available balance until it is secure)."""
        account = account or self.k.id
        with self.lock:
            return max(0, self.final_in.get(account, 0) - self._spent(account) - self.locked(account))

    def waiting_state(self, rid: str):
        """A payment to me by its id: «secure» (final), «uncovered» / «waiting» (in the waiting slot, as in pending_in) or
        None (neither: dropped or never here). A relay's credit policy follows it (node._unpaid, task 604e)."""
        with self.lock:
            if rid in self.final_ids:
                return "secure"
            for q in self.waiting:
                if receipt_id(q) == rid:
                    return "uncovered" if self.checkpoint is not None and not self._covered(q) else "waiting"
            return None

    def _waiting_note(self, q) -> str:
        """Why a receipt sits in the waiting slot, as the app says it (under the lock)."""
        if self.checkpoint is not None and not self._covered(q):
            return "the payer is not covered in the list this device holds"
        if q["from"] in self.bound and not self.complete(q):
            return "part of the payer's payment history is missing here; it arrives when that device is back in reach"
        return "waiting for the confirmers' certificate"

    def pending_in(self) -> list:
        """My OFFLINE PAYMENTS (unconfirmed): receipts to me in the waiting slot and receipts to me that reached the list by
        gossip without an online check. Each: id, from, amount, state «offline», why («waiting» / «unchecked»), since."""
        with self.lock:
            # «uncovered» (0.99, task 5874): with a checkpoint held, a waiting payment whose payer the base plus the list
            # does not cover (same test as the confirmers' vote_for) can never get a certificate from THIS view; it stays
            # in the slot (the view may still change), the app can say so (phone «Phone A» 22.12.2026: 835 relay payments
            # from a forked derivation, no confirmer ever saw that money)
            out = [{"id": receipt_id(q), "from": q["from"], "amount": q["amount"], "state": OFFLINE,
                    "why": "uncovered" if self.checkpoint is not None and not self._covered(q) else "waiting",
                    "since": self.waiting_t.get(receipt_id(q)),
                    # what the payment waits for, in words (task a256: the PC read «Offline payments · not confirmed yet»
                    # while it was online; the three receipts waited for the payer's missing history)
                    "note": self._waiting_note(q)} for q in self.waiting]
            seen = {x["id"] for x in out}   # the same receipt may wait here and sit in the list by gossip: once
            for rid, q in self.redeemed.items():
                if q["to"] == self.k.id and rid not in self.final_ids and rid not in seen and q["from"] != self.g["issuer"]:
                    out.append({"id": rid, "from": q["from"], "amount": q["amount"], "state": OFFLINE, "why": "unchecked",
                                "since": self.waiting_t.get(rid)})
            return out

    def unchecked_to_me(self, limit=8) -> list:
        """Receipts to me that gossip listed without a check and that hold no certificate here: the newest `limit`. With a
        committee they only become secure with a certificate, so the node asks the confirmers for them (node
        _ask_certs_for_waiting). Before 0.65 nobody asked: a payment heard before the first stake stayed «offline» forever
        (Phone C 16.12.2026, task 27a7: 10,000,000 BYTE from the Phone B, sent 00:57, the committee formed at 00:58)."""
        with self.lock:
            out = [q for rid, q in self.redeemed.items()
                   if q["to"] == self.k.id and rid not in self.final_ids and rid not in self.certs
                   and q["from"] not in (self.g["issuer"], reward.RULE_ACCOUNT) and q["from"] not in self.blocked]
        return out[-limit:] if limit else out

    def pending_total(self) -> int:
        return sum(x["amount"] for x in self.pending_in())

    def receipt_state(self, q: dict) -> str:
        """SECURE for a receipt this list holds as secure, else OFFLINE (waiting, unchecked, or not known here)."""
        with self.lock:
            return SECURE if receipt_id(q) in self.final_ids else OFFLINE

    def confirm_online(self) -> list:
        """Online (K witnesses): receipts to me that reached the list by gossip without a check are checked now against the
        list (same test as `accept` online: listed, covered, no other version) and become secure. Returns them.
        With confirmers (a committee with weight): only receipts that hold a certificate here become secure."""
        done = []
        with self.lock:
            certs_rule = self.committee_active()
            for rid, q in list(self.redeemed.items()):
                if q["to"] != self.k.id or rid in self.final_ids or q["from"] == self.g["issuer"] or q["from"] in self.blocked:
                    continue
                if certs_rule and rid not in self.certs and q["chip"] is None:
                    continue
                self._make_final(q)
                done.append(q)
        return done

    def _make_final(self, q: dict):
        rid = receipt_id(q)
        if rid in self.final_ids:
            return
        self.checked.add(rid)
        self._j("k", rid)
        self.final_ids.add(rid)
        self._vouchable(q)
        self.final_in[q["to"]] = self.final_in.get(q["to"], 0) + q["amount"]
        if rid in self.certs:   # counted as certified cover so far, now as final (audit 6373 C5)
            self.cert_in[q["to"]] = self.cert_in.get(q["to"], 0) - q["amount"]
        self.waiting_t.pop(rid, None)

    def _spent(self, account) -> int:
        """Bound TPM purse: what it spent before the binding (fixed in the binding) + its TPM receipts known here. After a
        checkpoint that settled TPM numbers of the purse (base next > v0) the checkpoint's outgoing stands in for the
        receipts it deleted (task 5874): before, only out_before + the receipts still held counted, so on every node
        that had pruned, a purse looked richer by all it spent before the checkpoint and could have spent that again."""
        b = self.bound.get(account)
        if b is None:
            return self.outgoing.get(account, 0)
        before = b["out_before"]
        base = self.base.get(account)
        if base is not None and base[2] > b["v0"]:
            before = max(before, base[1])
        return before + self.chip_out.get(account, 0)

    def chip_kind(self):
        """"tpm" if my account is a bound TPM purse and this device can reach its TPM, else None."""
        return tpmchip.KIND if self.chip is not None else None

    def pay(self, to: str, amount: int, reference="") -> dict:
        """Debit, increase the counter, sign: one step under the lock. No overdraft."""
        if not _whole(amount) or amount <= 0:
            raise Rejected("format", f"Amount must be a positive whole number of units (1 BYTE = {units.UNITS_PER_BYTE} units)")
        if amount < units.MIN_RECEIPT:
            raise Rejected("format", f"Amount is below the smallest receipt of {fmt_units(units.MIN_RECEIPT)} BYTE")
        if not valid_account(to) or not isinstance(reference, str):
            raise Rejected("format", "Recipient is not a valid account")
        with self.lock:
            self._gate()
            if self.k.id in self.blocked:
                raise Rejected("fraud", "This account is blocked: a proof shows it spent one number twice "
                                        "(a restored backup or a copy of the key); nobody accepts its receipts any more")
            if self.available() < amount:
                held = self.balance() - self.available()
                raise Rejected("coverage", f"Balance too low: {held} {UNIT} are offline payments, not confirmed yet"
                               if self.balance() >= amount and held > 0 else "Balance too low (no overdraft)")
            while f"{self.k.id}:{self.counter}" in self.redeemed:
                self.counter += 1
            if self.k.id in self.bound:
                q = self._pay_tpm(to, amount, reference)
            else:
                q = sign_receipt(self.k, self.network, to, amount, self.counter, reference)
            self.counter += 1
            self._record(q)
            return q

    def _pay_tpm(self, to, amount, reference) -> dict:
        """Bound account: the number is the next TPM counter value, the TPM proves it was used for exactly this receipt.
        If the counter moved on without a receipt (another program incremented it, or a proof got lost), no recipient
        could ever tell that nothing was spent at the missing number, so the purse stops and needs a new binding
        (tools/tpm_helper/bind_purse.py) instead of signing receipts nobody can accept."""
        if self.chip is None:
            raise Rejected("chip", "This account is bound to a TPM purse, but this device has no access to that TPM")
        try:
            now = self.chip.counter()
            if now + 1 != self.counter:
                raise Rejected("chip", f"TPM counter is at {now}, the purse expects {self.counter - 1}: numbers were used "
                                       "outside this purse; it needs a new binding (tools/tpm_helper/bind_purse.py)")
            q = {"network": self.network, "from": self.k.id, "to": to, "amount": int(amount), "counter": self.counter,
                 "reference": reference, "chip": {"kind": tpmchip.KIND}}
            q["chip"] = {"kind": tpmchip.KIND, "proof": self.chip.proof(receipt_text(q), self.counter)}
        except tpmchip.ChipError as e:
            raise Rejected("chip", f"TPM: {e}") from e
        q["sig"] = self.k.sign(receipt_text(q))
        return q

    def context(self, q: dict) -> list:
        """What a payment of my bound purse carries along so the recipient can check it offline: every receipt of mine
        since the binding (each with its TPM proof), then the receipts that brought money to me (newest first)."""
        if self.k.id not in self.bound:
            return []
        v0 = self.bound[self.k.id]["v0"]
        with self.lock:
            mine = sorted((x for x in self.redeemed.values() if x["from"] == self.k.id and x["counter"] >= v0
                           and x["sig"] != q["sig"]), key=lambda x: x["counter"])
            got = [x for x in self.redeemed.values() if x["to"] == self.k.id and x["from"] != self.g["issuer"]]
        return (mine + got[::-1])[:tpmchip.HISTORY_MAX]

    def complete(self, q: dict) -> bool:
        """Every number of the payer from the binding up to q is known here (each one checked with its TPM proof).
        With a checkpoint that settled TPM numbers of the payer (base next > v0) the chain starts at the checkpoint's
        next number (task 5874, 22.12.2026): the numbers below it are inside the certified state (their money is in
        `base`, _check_format refuses them as replays, adopt_checkpoint deleted them here), so none of them can be
        counted again, and a double spend would need a second receipt of a number >= base next, which the unbroken
        proof chain from there on excludes exactly as before. Without a checkpoint nothing changes."""
        b = self.bound.get(q["from"])
        if b is None:
            return False
        start = max(b["v0"], self.base.get(q["from"], [0, 0, 0])[2])
        return all(f"{q['from']}:{v}" in self.redeemed for v in range(start, q["counter"]))

    def unanchored(self) -> bool:
        """No checkpoint yet and nothing secure of mine in the list beyond the genesis: this node has no certified past of
        its own to defend, so its FIRST checkpoint may come trusted from an own device or a contact (node
        _checkpoint_msg, docs/NOTARY.md «weak subjectivity»). Round rewards it derived for OTHER accounts and payments
        that still wait do not anchor it (phone A after its fresh install, 22.12.2026, task 5874: six derived round
        rewards made it «not brand-new», so it never took the PC's checkpoint, its committee never matched the PC's and
        every payment to it stayed «Offline payment · not confirmed»)."""
        with self.lock:
            if self.checkpoint is not None:
                return False
            return not any(q["to"] == self.k.id and q["from"] != self.g["issuer"]
                           for rid, q in self.redeemed.items() if rid in self.final_ids)

    # --- Acceptance rule ---
    def _check_format(self, q: dict, epoch=None):
        """Every field with its exact type before anything else. Malformed entries from the network raise Rejected
        (never KeyError/TypeError that would abort a whole gossip list), and the number cannot be "1" next to 1
        (same receipt id, false double-spend alarm) or a float/bool."""
        if not isinstance(q, dict) or q.get("network") != self.network:
            raise Rejected("network", "Receipt from a different network")
        if q.get("from") == reward.RULE_ACCOUNT:
            # round reward (mesh/reward.py): no key, no signature; shape and arithmetic of the rule instead. Whether the
            # lots behind it are real is checked where a node derives it (lottery.settle -> record_rule), never on gossip.
            try:
                reward.check_receipt(q, self.network)
            except reward.BadRule as e:
                raise Rejected("format", f"Rule receipt refused: {e}") from e
            if reward.is_mint(q) and q["chip"]["round"] <= self.rule_pruned_round():   # same bound as record_rule (task dc24)
                raise Rejected("replay", "Rule receipt is older than the checkpoint: its round is already settled there")
            return
        if not _whole(q.get("amount")) or q["amount"] < units.MIN_RECEIPT:
            raise Rejected("format", "Invalid amount (below the smallest receipt of 1 BYTE, or not a whole number of units)")
        if not _whole(q.get("counter")) or q["counter"] < 0:
            raise Rejected("format", "Invalid number")
        if not valid_account(q.get("from")):
            # before _settled: a list or a dict as "from" is unhashable, and the base lookup raised a TypeError that
            # aborted the whole gossip page of a neighbour (fuzzing 29.12.2026, release checklist R10)
            raise Rejected("format", "Malformed receipt")
        if self._settled(q):
            raise Rejected("replay", "Receipt is older than the checkpoint: its number is already settled there")
        if not (valid_account(q.get("from")) and valid_account(q.get("to")) and isinstance(q.get("reference"), str)
                and "chip" in q and (q["chip"] is None or isinstance(q["chip"], dict))
                and isinstance(q.get("sig"), str) and _HEX128.fullmatch(q["sig"])):
            raise Rejected("format", "Malformed receipt")
        try:
            text = receipt_text(q)
        except (TypeError, ValueError, RecursionError) as e:   # a lone surrogate in a text field cannot be encoded (security
            raise Rejected("format", "Malformed receipt text") from e   # audit 6373); a chip dict nested thousands deep (fuzzing)
        if len(text) > fraud.PROOF_BYTES_MAX // 2:
            # the same bound as fraud._signed_receipt: a receipt too big for a fraud proof could be double spent
            # without ever being provable (audit dc24, finding 5)
            raise Rejected("format", "Receipt too large (its two versions could never be proven as a double spend)")
        if not verify(q["from"], text, q["sig"]):
            raise Rejected("signature", "Invalid signature")
        b = self.bound.get(q["from"])
        if b is None:
            if q["chip"] is not None:
                raise Rejected("format", "Unknown chip credential")
        elif q["counter"] >= b["v0"]:
            try:
                tpmchip.check_proof(q, b)
            except (tpmproof.Bad, ValueError, TypeError, KeyError) as e:
                raise Rejected("chip", f"TPM proof refused: {e}") from e
        elif fingerprint(q) not in b["before_set"]:
            raise Rejected("chip", "Account is bound to a TPM purse: this receipt is neither TPM-proven nor one of "
                                   "its receipts from before the binding")
        elif q["chip"] is not None:
            # a TPM receipt of an older binding on the same counter, named in this one (re-binding, task 96c3): its proof
            # still holds on the counter, the TPM gave that number once
            try:
                tpmchip.check_proof(q, b)
            except (tpmproof.Bad, ValueError, TypeError, KeyError) as e:
                raise Rejected("chip", f"TPM proof refused: {e}") from e
        self._later_rules(q, epoch)

    def _later_rules(self, q: dict, epoch=None):
        """The rules switched on later (LATER_RULES) that are in force in `epoch` (None = this node's epoch now)."""
        if not self.rules_on:
            return
        e = self.now_epoch() if epoch is None else int(epoch)
        for name, first in sorted(self.rules_on.items()):
            check = LATER_RULES.get(name)
            if check is not None and e >= first:
                why = check(self, q)
                if why:
                    raise Rejected("rule", f"Rule {name} (in force from epoch {first}): {why}")

    def _settled(self, q: dict) -> bool:
        """The number lies inside the adopted checkpoint's base: a replay. _check_format asks this outside the lock;
        accept, take_cert and vote_for ask again under it, because adopt_checkpoint can move the base in between and a
        settled receipt would be credited a second time (audit dc24, finding 6)."""
        b0 = self.base.get(q.get("from"))
        return b0 is not None and q["counter"] < b0[2]

    def _covered(self, q: dict) -> bool:
        if q["from"] == reward.RULE_ACCOUNT:
            return self._rule_covers(q)
        return self._spent(q["from"]) + self.locked(q["from"]) + q["amount"] <= self.incoming.get(q["from"], 0)

    def _rule_covers(self, q: dict) -> bool:
        """BYTE like Bitcoin (owner 16.12.2026 11:44, task 85c1): the rule account holds nothing from the genesis, it
        mints. A minting receipt fits only inside the reward of its round (reward.reward), and everything the rule
        account ever paid out minus what was paid into it (wage tickets, fees it pays out again) never passes reward.TOTAL (the cap of the rule: 1.585 ZB since 0.125, 21 YB in old networks):
        the circulation can never be larger than the cap, whatever a node derives."""
        if reward.is_mint(q):
            r = q["chip"]["round"]
            fees = int((q["chip"].get("fees") or 0))   # fees paid out again with this round (15:07): the global bound
            # security audit 6373: the field is the receipt's own claim; never more than was ever paid INTO the rule account
            fees = min(fees, self.incoming.get(reward.RULE_ACCOUNT, 0))
            if self.minted_round.get(r, 0) + q["amount"] > reward.reward(r) + fees:   # below keeps them inside what came in
                return False
        rule = reward.RULE_ACCOUNT
        cap = reward.TOTAL
        if cap is None:
            # a rule without an upper bound (fine halving, then a tail): what the schedule has minted by the end of the
            # HIGHEST round this ledger holds a mint of, or the receipt's round, whichever is later. Up to 0.182 the bound
            # was the receipt's own round: a certificate that arrives late, after later rounds are minted, was refused on
            # every running node (round 4 of the network of 31.12.2026 came at 00:27 when rounds 2, 3, 6, 7 and 8 held
            # 160 EB = emitted(5): «more than the reward of the round or than the cap of the rule» on all seven nodes),
            # while a node replaying the same certificates in order minted it: the supply diverged (release watch run 22,
            # task 06b2). Every round stays inside its own reward above, so the total of the rule never passes what the
            # schedule has minted up to the highest round minted.
            cap = reward.cap_at(max(q["chip"]["round"], self.top_minted_round()))
        return self.outgoing.get(rule, 0) + q["amount"] <= self.incoming.get(rule, 0) + cap

    def top_minted_round(self) -> int:
        """The highest round this ledger holds a minting receipt of (-1: none). The schedule bound of _rule_covers."""
        return max((r for r, v in self.minted_round.items() if v > 0), default=-1)   # a round taken back (_unrecord) counts no more

    def _well_formed(self, q) -> bool:
        try:
            self._check_format(q)
            return True
        except Rejected:
            return False

    def _covered_final(self, q: dict) -> bool:
        return self._spent(q["from"]) + self.locked(q["from"]) + q["amount"] <= self.final_in.get(q["from"], 0)

    def _record(self, q: dict, checked=False):
        q = deepcopy(q)  # caller-owned dictionaries must not mutate signed evidence or accounting
        self._j("q", q, bool(checked))
        if checked:
            self.checked.add(receipt_id(q))
        # a round reward is secure here: it enters the list only from this node's own derivation (record_rule) or its own
        # saved state; gossip, accept and certificates refuse it (task 27a7: after a restart with a checkpoint the Phone C held
        # 50 of its rewards, 713 EB, as «offline payments», because the checked list had been cut, see __init__)
        if (q["from"] in (self.g["issuer"], self.k.id, reward.RULE_ACCOUNT) or receipt_id(q) in self.checked
                or (q["from"] in self.bound and self._covered_final(q))):
            self.final_in[q["to"]] = self.final_in.get(q["to"], 0) + q["amount"]
            self.final_ids.add(receipt_id(q))
            self.waiting_t.pop(receipt_id(q), None)
            if self.log is not None:
                self._vouchable(q)
        self.redeemed[receipt_id(q)] = q
        self.incoming[q["to"]] = self.incoming.get(q["to"], 0) + q["amount"]
        self.outgoing[q["from"]] = self.outgoing.get(q["from"], 0) + q["amount"]
        if receipt_id(q) in self.certs and receipt_id(q) not in self.final_ids:   # certified, not to me (audit 6373 C5)
            self.cert_in[q["to"]] = self.cert_in.get(q["to"], 0) + q["amount"]
        if reward.is_mint(q):
            r = q["chip"]["round"]
            self.minted_round[r] = self.minted_round.get(r, 0) + q["amount"]
            if q["chip"].get("role") in ("relay", "start"):
                self._note_wage(q)
        b = self.bound.get(q["from"])
        if b is not None and q["counter"] >= b["v0"]:
            self.chip_out[q["from"]] = self.chip_out.get(q["from"], 0) + q["amount"]

    def _note_wage(self, q: dict):
        """The relay wage of a round, per account (one relay/start receipt per account and round, so recording a receipt
        twice changes nothing). Rounds older than three days go: the name price looks back two days at most."""
        self.rule_day.setdefault(q["chip"]["round"], {})[q["to"]] = q["amount"]
        if len(self.rule_day) > RULE_DAY_KEEP:
            for r in sorted(self.rule_day)[:len(self.rule_day) - RULE_DAY_KEEP]:
                del self.rule_day[r]

    def accept(self, q: dict, online: bool, context: list | None = None, cert: dict | None = None) -> dict:
        """Receipt addressed to me. TPM purse: also offline, once its whole history is known here and covers it.
        With confirmers (somebody staked): a receipt without a chip is secure only with a valid CERTIFICATE (mesh/notary.py),
        else it waits as an offline payment until a certificate arrives. Without confirmers: only online and covered,
        otherwise waiting slot (error offline)."""
        self._check_format(q)
        if q["from"] == reward.RULE_ACCOUNT:
            raise Rejected("format", "Round rewards are derived by every node itself, never sent as a payment")
        if q["to"] != self.k.id:
            raise Rejected("recipient", "Receipt is not addressed to this account")
        with self.lock:
            if self._settled(q):   # again under the lock: a checkpoint may have moved the base since _check_format
                raise Rejected("replay", "Receipt is older than the checkpoint: its number is already settled there")
            self._check_blocked(q)
            if isinstance(context, list) and q["from"] in self.bound:
                # the payer's history only: a round reward in it would be money from nothing (audit dc24, finding 1)
                self._absorb([x for x in context[:tpmchip.HISTORY_MAX] if isinstance(x, dict) and not reward.is_rule(x)], passes=8)
            rid = receipt_id(q)
            certs_rule = self.committee_active()
            held = self.certs.get(rid)   # the certificate kept here (check_waiting hands it back: checked when it was kept)
            cert_ok = cert is not None and (cert is held or self._cert_for(cert, q))
            old = self.redeemed.get(rid)
            if old is not None:
                if receipt_text(old) == receipt_text(q):
                    if rid in self.final_ids:
                        return q   # already listed via reconciliation (core P1); counts only once
                    if cert_ok:
                        self._keep_cert(cert)
                        self._make_final(q)
                    elif certs_rule and q["chip"] is None:
                        self.waiting_t.setdefault(rid, time.time())
                        raise Rejected("offline", "offline payment: waiting for the confirmers' certificate")
                    elif online:   # listed by gossip: the online check makes it secure
                        self._make_final(q)
                    else:
                        self.waiting_t.setdefault(rid, time.time())
                        raise Rejected("offline", "no chip: offline payment, waiting for the online check")
                    return q
                if held is not None:
                    # the slot is settled HERE already: a second certified version never replaces it (security audit 6373,
                    # C1: the weakest committee of three weeks could re-certify any slot); the confirmers that signed both
                    # are slashed by the pair of their votes instead (_cert_equivocations, as in take_cert)
                    if cert is not None:
                        self._cert_equivocations(held, cert)
                    self._conflict(old, q)
                    raise Rejected("duplicate", "Double spend: this number is certified here with other content; "
                                                "the proof blocks this payer everywhere it arrives")
                if cert_ok:   # the confirmers settled the slot with THIS version: it replaces the one heard first (uncertified)
                    self._conflict(old, q)
                    self._unrecord(old)
                    self._keep_cert(cert)
                    self._record(q, checked=True)
                    self._recheck_stake(old["to"])   # a stake the replaced version covered (audit dc24, finding 8)
                    return q
                self._conflict(old, q)
                raise Rejected("duplicate", "Double spend: number already redeemed with different content; "
                                            "the proof blocks this payer everywhere it arrives")
            if cert_ok:   # more than 2/3 of the stake saw the payer covered: the certificate is the check
                self._keep_cert(cert)
                self._record(q, checked=True)
                return q
            if q["from"] in self.bound:
                # always the whole history: a missing number could be a payment of the same money elsewhere
                if self.complete(q):
                    if not (self._covered(q) if online else self._covered_final(q)):
                        raise Rejected("coverage", "TPM purse not covered: its history spends more than it received"
                                       + ("" if online else " (offline only money that cannot itself be a double spend counts)"))
                    self._record(q, checked=online)
                    return q
                if len(self.waiting) < WAITING_MAX and all(w["sig"] != q["sig"] for w in self.waiting):
                    self.waiting.append(q)
                    self.waiting_t.setdefault(receipt_id(q), time.time())
                raise Rejected("offline", "TPM purse: part of its history is missing, waiting until it arrives")
            if certs_rule or not online:
                if len(self.waiting) < WAITING_MAX and all(w["sig"] != q["sig"] for w in self.waiting):
                    self.waiting.append(q)
                    self.waiting_t.setdefault(receipt_id(q), time.time())
                if certs_rule:
                    raise Rejected("offline", "offline payment: waiting for the confirmers' certificate")
                raise Rejected("offline", "no chip: offline payment, waiting for the online check")
            if not self._covered(q):
                raise Rejected("coverage", "Payer not covered according to the list")
            self._record(q, checked=True)
            return q

    def entries(self) -> list:
        with self.lock:
            return list(self.redeemed.values())

    def pages(self, size=LIST_MAX, after=None) -> list:
        """The whole list in pages of at most `size` entries, in the order this list recorded them (a receipt comes after
        the ones that covered it), so a neighbour can absorb page by page. Before, the list went in ONE message and a
        neighbour dropped it whole above LIST_MAX: 4097 receipts in the network stopped every new node from syncing.
        `after`: id of the last receipt a neighbour already got from here: only the newer ones (a link that comes back after
        a few seconds does not get megabytes again, owner 15.12.: flapping hotspot links); unknown id = the whole list."""
        with self.lock:
            keys = [k for k, q in self.redeemed.items() if q["from"] != self.g["issuer"]]   # genesis: everyone has it
            if after is not None and after in self.redeemed and after in keys:
                keys = keys[keys.index(after) + 1:]
            items = [self.redeemed[k] for k in keys]
        return [items[i:i + size] for i in range(0, len(items), size)] or [[]]

    def last_id(self):
        """Id of the newest receipt in the list (for pages(after=...)), or None."""
        with self.lock:
            return next(reversed(self.redeemed), None) if self.redeemed else None

    def cert_pages(self, size=LIST_MAX, after=None) -> list:
        """Every certificate in pages (a new neighbour learns which receipts are settled). `after`: key of the last
        certificate a neighbour already got from here (see last_cert_id): only the newer ones; unknown key = all."""
        with self.lock:
            keys = list(self.certs)
            if after is not None and after in self.certs:
                keys = keys[keys.index(after) + 1:]
            items = [self.certs[k] for k in keys]
        return [items[i:i + size] for i in range(0, len(items), size)]

    def last_cert_id(self):
        """Key of the newest certificate (for cert_pages(after=...)), or None."""
        with self.lock:
            return next(reversed(self.certs), None) if self.certs else None

    def stake_records(self) -> list:
        with self.lock:
            return [s for recs in self.stakes.values() for s in recs]

    def absorb_list(self, entries: list) -> dict:
        """Gossip: take over new, valid, covered entries; the first version wins. One message holds at most LIST_MAX
        entries (a page, see `pages`); longer messages are refused, the list itself has no limit."""
        if not isinstance(entries, list) or len(entries) > LIST_MAX:
            return {"new": 0, "conflicts": 0, "rejected": "list too long"}
        # round rewards never travel: each node derives them from its own lots (record_rule); a neighbour's version is
        # not evidence (it could pay itself). Only my own saved state (restart, _absorb) brings them back.
        return self._absorb([q for q in entries if not reward.is_rule(q)], passes=4)

    def record_rule(self, receipts: list) -> list:
        """Round-reward receipts this node derived itself (mesh/lottery.settle): checked against the rule, inside the
        reward of their round and the cap (_rule_covers), recorded as secure. The same number twice is recorded once. Returns the new ones."""
        new = []
        with self.lock:
            for q in receipts:
                try:
                    reward.check_receipt(q, self.network)
                except reward.BadRule as e:
                    raise Rejected("format", f"Rule receipt refused: {e}") from e
                if receipt_id(q) in self.redeemed:
                    continue
                if reward.is_mint(q) and q["chip"]["round"] <= self.rule_pruned_round():
                    raise Rejected("coverage", "Rule refused: this round is already inside the adopted checkpoint")
                if not self._covered(q):
                    raise Rejected("coverage", "Rule refused: more than the reward of the round or than the cap of the rule")
                self._record(q, checked=True)
                new.append(deepcopy(q))
        return new

    def _absorb(self, entries: list, passes: int, own_state: bool = False) -> dict:
        """own_state: the constructor replaying this node's saved list, the only caller that may bring round rewards
        back. Every other way in (gossip pages, a TPM payer's context) drops them: a rule receipt has no key and no
        signature, and before task dc24 a payment of any bound purse could carry forged rewards to any account in its
        context, which _record booked as secure by origin (audit dc24, finding 1)."""
        new = conflicts = 0
        pending = _page_order(entries)
        with self.lock:
            # several passes so that chains (A pays B, B pays C) are covered in any order
            for _ in range(passes):
                rest = []
                for q in pending:
                    if not own_state and reward.is_rule(q):
                        continue
                    try:
                        self._check_format(q)
                    except Rejected:
                        continue
                    old = self.redeemed.get(receipt_id(q))
                    if old is not None:
                        if receipt_text(old) != receipt_text(q):
                            conflicts += 1
                            self.discarded += 1
                            self._conflict(old, q)
                        continue
                    if q["from"] in self.blocked:
                        continue   # a proven double spender: nothing new of this key is recorded here
                    if (q["from"] not in self.bound or self.complete(q)) and self._covered(q):
                        self._record(q)
                        new += 1
                    else:
                        rest.append(q)
                if not rest or len(rest) == len(pending):
                    break
                pending = rest
        return {"new": new, "conflicts": conflicts}

    def check_waiting(self, online: bool) -> list:
        """Online: every waiting receipt, and every receipt to me that gossip listed without a check (confirm_online).
        Offline: only TPM receipts whose missing history has arrived meanwhile."""
        accepted = []
        with self.lock:
            if online:
                done = self.confirm_online()
                accepted.extend(done)
                ids = {receipt_id(q) for q in done}
                self.waiting = [w for w in self.waiting if receipt_id(w) not in ids]   # the same receipt counted once
            rest = []
            for q in self.waiting:
                cert = self.certs.get(receipt_id(q))
                if cert is None and not online and not (q.get("from") in self.bound and self.complete(q)):
                    rest.append(q)
                    continue
                try:
                    accepted.append(self.accept(q, online, cert=cert))
                except Rejected as e:
                    if e.reason in ("coverage", "offline"):
                        rest.append(q)
            self.waiting = rest
        return accepted

    def total_supply(self) -> int:
        """BYTE IN CIRCULATION (task 85c1): what the genesis gave (nothing on the main network) plus what the rule account
        minted and passed on, minus what was paid into it (fees and wage tickets until their payout). Starts at 0
        and grows with every round; never above max_supply()."""
        rule = reward.RULE_ACCOUNT
        with self.lock:
            net = self.outgoing.get(rule, 0) - self.incoming.get(rule, 0)
        return sum(q["amount"] for q in self.g["allocation"]) + net

    def max_supply(self) -> int:
        """The most that can ever circulate: the genesis allocation (0 on the main network) + the cap of the rule (reward.TOTAL: 1.585 ZB since 0.125, 21 YB in old
        networks). None under the fine halving: that rule has no upper bound (1 EB a round for ever after the first 1 YB)."""
        if reward.TOTAL is None:
            return None
        return sum(q["amount"] for q in self.g["allocation"]) + reward.TOTAL


    def digest(self) -> str:
        """Digest over every receipt id with its full commitment: the content of a signed list head (mesh/witness.py).
        Two nodes with the same digest hold the same list (ids and versions) on top of the same checkpoint."""
        with self.lock:
            items = sorted(f"{rid}={commitment(q)}" for rid, q in self.redeemed.items())
            cp = notary.cp_commitment(self.checkpoint["checkpoint"]) if self.checkpoint else ""
        return sha(b"BYTE-list", cp.encode(), "\n".join(items).encode()).hex()

    # --- Fraud proofs (mesh/fraud.py) ---
    def _check_blocked(self, q: dict):
        if q["from"] in self.blocked:
            raise Rejected("fraud", "Payer is blocked: a proof shows this account spent one number twice")

    def _conflict(self, old: dict, other: dict):
        """Two versions of one number: build the proof (if the pair really proves it), keep it, block the key."""
        try:
            p = fraud.make(old, other)
        except fraud.BadProof:
            return None
        return self._add_proof(p)

    def _add_proof(self, p: dict):
        """Keep a checked proof (one per key: the first proof blocks the key, later numbers of it add nothing) about an
        account this list knows as funded. Returns the proof when it was new here, else None."""
        pid = fraud.proof_id(p)
        if pid in self.proofs or p["a"]["from"] in self.blocked:
            return None
        if self.incoming.get(p["a"]["from"], 0) <= 0:
            return None   # an account that never received anything cannot spend anything twice: no evidence worth keeping
        p = deepcopy(p)
        acc = p["a"]["from"]
        if len(self.proofs) >= fraud.PROOFS_MAX:
            # store full: the body is dropped, but the key is blocked here all the same and the proof is still handed
            # to the node once (before task dc24 a full store switched blocking off: the 1025th double spender went
            # free everywhere, and nothing ever pruned the store, audit finding 4). The block survives a restart
            # (state «blocked», journal «b») and a checkpoint (its id names the disputed number, see adopt_checkpoint).
            self.proofs_dropped += 1
            self._j("b", acc, pid)
        else:
            self.proofs[pid] = p
            self._j("p", p)
        self.blocked.setdefault(acc, pid)
        self.fresh_proofs.append(p)
        self.waiting = [w for w in self.waiting if w.get("from") != acc]   # never accepted later either
        # the stakes of everybody this payer paid are checked again (security audit 6373, C5): a stake is covered by
        # certified money only since task 3812, so a blocked payer's uncertified receipts never covered one, but a
        # recipient's cover may have moved (a replaced version, a checkpoint) and this is the moment to look
        for to in {q["to"] for q in self.redeemed.values() if q["from"] == acc and q["to"] in self.stakes}:
            self._recheck_stake(to)
        return p

    def take_proofs(self, proofs: list) -> int:
        """Gossip: proofs from a neighbour; only ones this ledger can verify itself count. Returns how many were new."""
        new = 0
        with self.lock:
            for p in proofs[:fraud.PROOFS_MAX] if isinstance(proofs, list) else []:
                try:
                    fraud.check(p, self.network)
                except fraud.BadProof:
                    continue
                if self._add_proof(p) is not None:
                    new += 1
        return new

    def take_fresh_proofs(self) -> list:
        """Proofs made or learned since the last call: the node spreads them to every neighbour."""
        with self.lock:
            fresh, self.fresh_proofs = self.fresh_proofs, []
            return fresh

    def conflict_with(self, other: dict):
        """A neighbour answered a vouch request with ITS version of a number I hold: a proof if it differs and is valid."""
        try:
            self._check_format(other)
        except Rejected:
            return None
        with self.lock:
            old = self.redeemed.get(receipt_id(other))
            if old is None or old["sig"] == other["sig"]:
                return None
            return self._conflict(old, other)

    def fraud_state(self) -> dict:
        """For /api/status: how many proofs and blocked keys this list holds, and whether my own key is among them."""
        with self.lock:
            return {"proofs": len(self.proofs), "blocked": len(self.blocked), "me_blocked": self.k.id in self.blocked,
                    "dropped": self.proofs_dropped, "disputed_held": len(self.disputed_held())}

    def is_blocked(self, account: str) -> bool:
        with self.lock:
            return account in self.blocked

    def disputed_held(self) -> list:
        """Receipts to me whose number is disputed by a proof: credited here, refused everywhere the proof arrived first."""
        with self.lock:
            return [q for pid, q in self.redeemed.items() if pid in self.proofs and q["to"] == self.k.id]

    # --- Countersignatures of neighbours (mesh/witness.py vouch) ---
    def add_vouch(self, rid: str, node_id: str, answer: dict) -> int:
        """A neighbour signed «I hold the same version of this receipt» (its signature over witness.vouch_text, checked by
        the node). Returns how many distinct neighbours did so."""
        with self.lock:
            from .witness import check_answer
            q = self.redeemed.get(rid)
            if (q is None or not check_answer(answer, self.network, node_id)
                    or answer["id"] != rid or answer["fp"] != commitment(q) or answer["s"] != "same"):
                return 0
            v = self.vouches.setdefault(rid, {})
            if len(v) < VOUCHERS_MAX or node_id in v:
                v[node_id] = deepcopy(answer)
                self._j("w", rid, node_id, v[node_id])
            if len(self.vouches) > VOUCH_MAX:
                for k in list(self.vouches)[:len(self.vouches) - VOUCH_MAX]:
                    del self.vouches[k]
            return len(v)

    def vouch_count(self, rid: str) -> int:
        with self.lock:
            return len(self.vouches.get(rid, {}))

    def vouch_items(self, limit=64) -> list:
        """My SECURE receipts without a chip that have fewer than VOUCHERS_MAX countersignatures: [[id, fingerprint], ...].
        Only secure ones: the question tells the payer that I hold its receipt as secure (node._vouch_ask flips its record).
        Not the certified ones: the confirmers' certificate already settles them, countersignatures add nothing (task ada7,
        measured 15.12.: the relay of the lab spent most of its time checking countersignatures of certified receipts, and
        every payment asked again about the newest 64). The candidates come from `vouchable` (newest VOUCH_MAX, the ones
        whose countersignatures are kept at all), so a payment no longer walks the whole list (py-spy 15.12.: 17 % of the
        relay's and 35 % of the recipient's CPU were this walk)."""
        with self.lock:
            mine, gone = [], []
            for rid in reversed(self.vouchable):
                if len(mine) >= limit:
                    break
                q = self.redeemed.get(rid)
                if q is None or rid not in self.final_ids or rid in self.certs or len(self.vouches.get(rid, {})) >= VOUCHERS_MAX:
                    gone.append(rid)
                else:
                    mine.append(q)
            for rid in gone:
                del self.vouchable[rid]
            return [[receipt_id(q), commitment(q)] for q in reversed(mine)]

    def answer_vouch(self, items: list) -> list:
        """What I can say about a neighbour's receipts: same version here, a different one (with it), or unknown."""
        out = []
        with self.lock:
            for it in items[:256] if isinstance(items, list) else []:
                if not (isinstance(it, list) and len(it) == 2 and isinstance(it[0], str) and isinstance(it[1], str)):
                    continue
                rid, fp = it
                mine = self.redeemed.get(rid)
                if mine is None:
                    out.append({"id": rid, "fp": fp, "s": "unknown"})
                elif commitment(mine) == fp and mine["from"] not in self.blocked:
                    out.append({"id": rid, "fp": fp, "s": "same"})
                else:
                    out.append({"id": rid, "fp": fp, "s": "conflict", "other": mine})
        return out

    def state(self) -> dict:
        with self.lock:
            return {"redeemed": [q for q in self.redeemed.values() if q["from"] != self.g["issuer"]],
                    "counter": self.counter, "waiting": self.waiting, "checked": sorted(self.checked),
                    "proofs": list(self.proofs.values()),
                    "vouches": {rid: dict(v) for rid, v in self.vouches.items()},
                    "stakes": [s for recs in self.stakes.values() for s in recs],
                    "slashes": list(self.slashes.values()), "certs": list(self.certs.values()),
                    "cp_voted": dict(self.cp_voted), "voted": dict(self.voted), "checkpoint": self.checkpoint,
                    "blocked": {a: pid for a, pid in self.blocked.items() if pid not in self.proofs},
                    "unlock_seen": {a: {lid: list(v) for lid, v in lots.items()} for a, lots in self.unlock_seen.items() if lots},
                    "rule_day": {str(r): dict(d) for r, d in self.rule_day.items()}}

    @staticmethod
    def replay(state, ops: list) -> dict:
        """The saved state (snapshot) with the journal lines after it applied in order: what state() returned at the last
        journal line. Every step is idempotent (a line repeated after a crash changes nothing), so a snapshot that already
        holds some of the lines is fine. Unknown or broken lines are skipped."""
        st = dict(state or {})

        def rid_of(q):
            try:
                return receipt_id(q)
            except (KeyError, TypeError):
                return None
        red = {rid_of(q): q for q in st.get("redeemed", []) if isinstance(q, dict)}
        certs = {rid_of(c.get("receipt")): c for c in st.get("certs", []) if isinstance(c, dict)}
        checked = set(st.get("checked", []))
        stakes = {s.get("sig"): s for s in st.get("stakes", []) if isinstance(s, dict)}
        slashes = {p.get("notary"): p for p in st.get("slashes", []) if isinstance(p, dict)}
        proofs = {}
        for p in st.get("proofs", []):
            try:
                proofs[fraud.proof_id(p)] = p
            except (KeyError, TypeError, ValueError):
                pass
        vouches = {r: dict(v) for r, v in (st.get("vouches") or {}).items() if isinstance(v, dict)}
        cp_voted = dict(st.get("cp_voted") or {})
        voted = dict(st.get("voted") or {})
        blocked = dict(st.get("blocked") or {})
        unlock_seen = {a: dict(v) for a, v in (st.get("unlock_seen") or {}).items() if isinstance(v, dict)}
        for op in ops:
            try:
                kind = op[0]
                if kind == "q":
                    r = rid_of(op[1])
                    red.setdefault(r, op[1])
                    if op[2]:
                        checked.add(r)
                elif kind == "u":
                    red.pop(op[1], None)
                    checked.discard(op[1])
                    vouches.pop(op[1], None)
                elif kind == "k":
                    checked.add(op[1])
                elif kind == "c":
                    certs.setdefault(rid_of(op[1]["receipt"]), op[1])
                elif kind == "s":
                    stakes[op[1]["sig"]] = op[1]
                elif kind == "x":
                    slashes[op[1]["notary"]] = op[1]
                elif kind == "p":
                    proofs[fraud.proof_id(op[1])] = op[1]
                elif kind == "w":
                    vouches.setdefault(op[1], {})[op[2]] = op[3]
                elif kind == "v":
                    cp_voted[op[1]] = op[2]
                elif kind == "o":            # my vote for a receipt version (one per slot per epoch, task dc24)
                    voted[op[1]] = op[2]
                elif kind == "b":            # a key blocked with its proof body dropped (store full, task dc24)
                    blocked[op[1]] = op[2]
                elif kind == "n":            # a lot first seen unlocking here: account, lot id, when, amount (task 3812)
                    unlock_seen.setdefault(op[1], {}).setdefault(op[2], [int(op[3]), int(op[4])])
                elif kind == "t":            # the small rest: own counter and the waiting slot (None = unchanged)
                    st["counter"] = max(st.get("counter", 0), op[1])
                    if op[2] is not None:
                        st["waiting"] = op[2]
                    if len(op) > 3 and isinstance(op[3], dict):   # the node's statistics (node.counters)
                        st["counters"] = op[3]
            except (IndexError, KeyError, TypeError, ValueError, AttributeError):
                continue
        red.pop(None, None)
        certs.pop(None, None)
        st.update(redeemed=list(red.values()), certs=list(certs.values()),
                  checked=sorted(x for x in checked if isinstance(x, str)),
                  stakes=sorted(stakes.values(), key=lambda s: s.get("t", 0)), slashes=list(slashes.values()),
                  proofs=list(proofs.values()), vouches=vouches, cp_voted=cp_voted, voted=voted,
                  blocked={a: pid for a, pid in blocked.items() if pid not in proofs}, unlock_seen=unlock_seen)
        return st

    # --- Confirmers with a stake (mesh/notary.py; owner 14.12. 20:34 / 21:21) ---
    def now_epoch(self) -> int:
        return notary.epoch_of(self.clock())

    def locked(self, account=None) -> int:
        """What an account's stake locks right now: not available, not covering a payment. An unlocking lot stays locked
        until notary.free_at: its own date, but at least UNBOND_S after THIS node first saw it unlocking (unlock_seen;
        security audit 6373, C4, task 3812: before, a back-dated unlock freed a double voter's stake in a day)."""
        account = account or self.k.id
        recs = self.stakes.get(account)
        seen = self.unlock_seen.get(account)
        if not recs and not seen:
            return 0
        return notary.locked_amount(recs or [], account in self.slashes, self.clock(), seen)

    def _note_unlocks(self, acc: str, s: dict, seen_t):
        """Remember when this node first saw each unlocking lot of `acc` (unlock_seen; the first sight wins). `seen_t`
        None = the lot's own date (the old rule: only while the constructor replays the own saved state, which this node
        admitted before, so an upgrade does not lock an honest holder's unlocking money for 21 more days). Lots whose
        local date has passed and that the holder dropped are forgotten."""
        lots = notary.lots_of(s)
        seen = self.unlock_seen.setdefault(acc, {})
        for x in lots:
            if x["until"] is None or x["id"] in seen:
                continue
            t0 = int(x["until"]) - notary.UNBOND_S if seen_t is None else int(seen_t)
            seen[x["id"]] = [t0, int(x["amount"])]
            self._j("n", acc, x["id"], t0, int(x["amount"]))
        held = {x["id"] for x in lots}
        now = self.clock()
        for lid in [lid for lid, (t0, _a) in seen.items() if lid not in held and t0 + notary.UNBOND_S <= now]:
            del seen[lid]
        if not seen:
            self.unlock_seen.pop(acc, None)

    def _stake_cover(self, acc: str) -> int:
        """Money a stake statement of `acc` may lock here: the certified state only (security audit 6373, C5, task 3812):
        the base of the adopted checkpoint, receipts secure here (genesis, my own, round rewards this node derived,
        chip receipts with their history, payments to me with their certificate) and certified receipts to other
        accounts (cert_in), minus everything spent. Before, every receipt heard by gossip counted: a 1-BYTE double spend
        to two own accounts gave two committees (each node admitted the stake of the version it heard first), and
        nothing re-checked when the payer was blocked. Round rewards are derived locally, so a stake from own rewards
        still covers everywhere."""
        return self.final_in.get(acc, 0) + self.cert_in.get(acc, 0) - self._spent(acc)

    def _park_stake(self, acc: str, s: dict) -> bool:
        """Keep a valid statement whose money is not here yet (stake_wait, the newest STAKE_WAIT_PER_ACCOUNT of an
        account); tried again when the list grows (retry_stakes), the oldest first. Not only the newest: a round's
        stakers are the statements of ITS epoch (`latest_before`), so a node that heals its list (a fork choice took back
        a round's money, 30.12.2026 task c95d) needs the statements of the hours in between too, in order, to derive the
        same stakes as the others for the rounds still open; with only the newest kept they were lost and every open
        round stayed «the proposer's inputs do not verify here (stakes)». Full (STAKE_WAIT_MAX, security audit 6373,
        C6): a parked statement of an account that holds nothing here makes room first, then the oldest; a newcomer
        that holds nothing here while every parked statement belongs to a funded account is not parked (free keys
        cannot evict honestly waiting statements). Returns whether the statement is parked."""
        mine = sorted(k for k in self.stake_wait if k[0] == acc)
        if (acc, s["t"]) in self.stake_wait:
            return True
        if len(mine) >= STAKE_WAIT_PER_ACCOUNT:
            if mine[0][1] >= s["t"]:
                return False   # older than everything parked: the newest ones matter more
            del self.stake_wait[mine[0]]
        if len(self.stake_wait) >= STAKE_WAIT_MAX:
            victim = next((k for k in self.stake_wait if self.incoming.get(k[0], 0) <= 0), None)
            if victim is None:
                if self.incoming.get(acc, 0) <= 0:
                    return False
                victim = next(iter(self.stake_wait))
            del self.stake_wait[victim]
        self.stake_wait[(acc, s["t"])] = deepcopy(s)
        return True

    def stake_worth_forwarding(self, account: str) -> bool:
        """Should the node pass on a statement of this account whose money is not here yet (stake_wait)? Only when the
        account holds money here or holds a chip place the node remembers (places_hook): a free key's statement is
        never forwarded (security audit 6373, C6: 4096 free keys were forwarded once network-wide, 4096 signature checks
        per message on every node). An admitted statement is always forwarded by the node, this is for the parked ones."""
        with self.lock:
            if self.incoming.get(account, 0) > 0 or account in self.stakes:
                return True
        hook = self.places_hook
        if hook is None:
            return False
        try:
            return account in (hook() or {})
        except Exception:   # noqa: BLE001 - the beacon is never a reason to drop a statement
            return False

    def take_stake(self, s: dict, check_cover=True, seen_t=None) -> bool:
        """A stake statement from the holder itself, from gossip or from my saved state. Kept when it is valid, newer than
        what I hold of that account and (for a lock) covered by the account's certified money here (_stake_cover).
        `seen_t`: when the network vouched for this statement at the latest (adopt_checkpoint: the epoch of the
        checkpoint that carries it), None = now; the unbonding clock of its unlocking lots starts there (_note_unlocks).
        Returns True when new."""
        if not notary.check_stake(s, self.network):
            return False
        # only the signed fields are kept: an unsigned extra field nested thousands deep passed the check and broke
        # deepcopy, the journal line and every forwarding of the statement (fuzzing 29.12.2026, release checklist R10)
        s = {k: s[k] for k in ("network", "account", "amount", "t", "until", "lots", "sig") if k in s}
        if s["t"] > int(self.clock()) + notary.EPOCH_S:
            return False   # security audit 6373: a statement dated ahead kept a dead device «fresh» («stake:live») for its whole date
        with self.lock:
            acc = s["account"]
            recs = self.stakes.setdefault(acc, [])
            if any(x["t"] >= s["t"] for x in recs):
                return False
            if recs and not notary.lots_follow(recs[-1], s):   # a lot never shortens its date or changes its amount
                return False
            if (recs and acc in self.slashes and sum(x["amount"] for x in notary.lots_of(s))
                    < sum(x["amount"] for x in notary.lots_of(recs[-1]))):
                # slashed: the record is frozen in what it locks (notary.locked_amount counts every lot for ever). A
                # hand-signed unlock changes nothing and may pass (so the checkpoint bodies of all nodes still agree),
                # but the statement that drops the lot after 21 days would free the stake: refused (audit dc24, finding 2).
                # An account without a record here still gets its first one (own state, a checkpoint body, gossip).
                return False
            if check_cover and sum(x["amount"] for x in notary.lots_of(s)) > self._stake_cover(acc):
                recs or self.stakes.pop(acc, None)
                # kept, not dropped (generalprobe 4: the PC's stake reached nodes before the round that paid it and was
                # lost there for good, so their committee and their staker part differed): tried again when the list grows
                self._park_stake(acc, s)
                return False
            self.stake_wait.pop((acc, s["t"]), None)
            recs.append(deepcopy(s))
            self._j("s", recs[-1])
            del recs[:-8]   # the history of an account's statements: enough for 8 epochs of changes
            self._committees.clear()
            self._note_unlocks(acc, recs[-1], None if self.log is None else (int(self.clock()) if seen_t is None else int(seen_t)))
            return True

    def retry_stakes(self) -> list:
        """Stake statements that waited for their money (take_stake): taken now when the list covers them. Returns the
        statements taken (the node passes them on)."""
        with self.lock:
            wait = sorted(self.stake_wait.values(), key=lambda x: x.get("t", 0))
            if not wait:
                return []
            took = []
            for st in wait:
                if self.take_stake(st):
                    took.append(deepcopy(st))
                elif any(x["t"] >= st["t"] for x in self.stakes.get(st["account"], [])):
                    self.stake_wait.pop((st["account"], st["t"]), None)   # a newer statement replaced it
            return took

    def my_lots(self) -> list:
        """My lots with their state (active / unlocking / free), newest statement."""
        with self.lock:
            recs = self.stakes.get(self.k.id, [])
            now = self.clock()
            seen = self.unlock_seen.get(self.k.id, {})
            return [dict(x, state="slashed" if self.k.id in self.slashes else notary.lot_state(x, now, (seen.get(x["id"]) or [None])[0]),
                         free_at=notary.free_at(x, (seen.get(x["id"]) or [None])[0]))
                    for x in notary.lots_of(recs[-1] if recs else None)]

    def _stake_statement(self, lots: list) -> dict:
        recs = self.stakes.setdefault(self.k.id, [])
        t = max(int(self.clock()), recs[-1]["t"] + 1 if recs else 0)
        s = notary.sign_lots(self.k, self.network, t, lots) if lots else notary.sign_stake(self.k, self.network, 0, t)
        recs.append(s)
        self._j("s", s)
        del recs[:-8]
        self._committees.clear()
        self._note_unlocks(self.k.id, s, t)   # my own unlock: seen when signed, so it takes exactly 21 days here
        return deepcopy(s)

    def _gate(self):
        """Refuse to sign anything from my account while `sync_gate` is set (a restore waits for its first sync)."""
        if self.sync_gate:
            raise Rejected("sync", self.sync_gate)

    def stake(self, amount: int) -> dict:
        """Lock `amount` of my own secure balance as ONE MORE lot (owner 16.12.2026: several stakes side by side, more at
        any time, also while another lot is unlocking). 0 = taking part without stake (task fe48) when nothing is locked.
        The weight counts from the next epoch. Returns the signed statement (the node spreads it)."""
        if not _whole(amount) or amount < 0 or 0 < amount < notary.MIN_STAKE:
            raise Rejected("format", f"The smallest stake is {fmt_units(notary.MIN_STAKE)} BYTE (or 0 to take part without stake)")
        with self.lock:
            self._gate()
            if self.k.id in self.slashes:
                raise Rejected("fraud", "This account's stake was slashed: it voted twice for one payment")
            lots = [x for x in notary.lots_of((self.stakes.get(self.k.id) or [None])[-1]) if x["until"] is None or x["until"] > self.clock()]
            if amount == 0:
                if lots:
                    raise Rejected("format", "You already have a stake: lock an amount or unlock a lot")
                return self._stake_statement([])
            if self.available() < amount:
                raise Rejected("coverage", f"Balance too low for a stake of {fmt_units(amount)} BYTE "
                                           f"(available {fmt_units(self.available())} BYTE)")
            if len(lots) >= notary.LOTS_MAX:
                raise Rejected("format", f"At most {notary.LOTS_MAX} lots at a time: collect the free ones first")
            t = max(int(self.clock()), (self.stakes.get(self.k.id) or [{"t": -1}])[-1]["t"] + 1)
            lid = os.urandom(4).hex()
            while any(x["id"] == lid for x in lots):
                lid = os.urandom(4).hex()
            lots.append({"id": lid, "amount": int(amount), "t": t, "until": None})
            return self._stake_statement(lots)

    def stake_age(self):
        """Epochs since my newest statement (0 = made in this epoch), None without one."""
        recs = self.stakes.get(self.k.id)
        return None if not recs else self.now_epoch() - notary.epoch_of(recs[-1]["t"])

    def renew_due(self) -> bool:
        """«stake:live»: is my statement due for its renewal (notary.RENEW_EPOCHS old or older)? Only with the tag, only
        with a statement of my own that is not slashed and still active (an account whose lots are all unlocking has
        nothing to keep fresh; a 0-stake «taking part» statement is renewed too)."""
        if self.live_epochs() is None or self.k.id in self.slashes:
            return False
        recs = self.stakes.get(self.k.id)
        if not recs:
            return False
        return recs[-1]["until"] is None and self.stake_age() >= notary.RENEW_EPOCHS

    def renew_stake(self) -> dict:
        """«stake:live» (task 4616): the same lots signed again with a newer time, nothing else changes; every other
        ledger takes it like any statement (take_stake: newer t, lots_follow true). Returns the statement (the node
        spreads it). Raises when nothing is staked."""
        with self.lock:
            self._gate()
            recs = self.stakes.get(self.k.id, [])
            if not recs:
                raise Rejected("format", "Nothing is staked")
            if self.k.id in self.slashes:
                raise Rejected("fraud", "This stake was slashed: it stays as it is")
            return self._stake_statement(notary.lots_of(recs[-1]))

    def unstake(self, lot_id=None) -> dict:
        """Unlock ONE lot (`lot_id`; None = every active lot): its weight is 0 from the next epoch, its money is free
        UNBOND_S (21 days) after this statement. The other lots stay as they are."""
        with self.lock:
            self._gate()
            recs = self.stakes.get(self.k.id, [])
            lots = notary.lots_of(recs[-1] if recs else None)
            active = [x for x in lots if x["until"] is None]
            if not active:
                raise Rejected("format", "Nothing is staked" if not lots else "Every lot is already unlocking")
            if self.k.id in self.slashes:
                raise Rejected("fraud", "This stake was slashed: it stays locked")
            if lot_id is not None and not any(x["id"] == lot_id and x["until"] is None for x in lots):
                raise Rejected("format", "No active lot with this id")
            t = max(int(self.clock()), recs[-1]["t"] + 1)
            for x in lots:
                if x["until"] is None and (lot_id is None or x["id"] == lot_id):
                    x["until"] = t + notary.UNBOND_S
            return self._stake_statement(lots)

    def collect_stake(self) -> dict:
        """Drop the lots whose date has passed from my list (their money has been spendable since that date)."""
        with self.lock:
            self._gate()
            recs = self.stakes.get(self.k.id, [])
            lots = notary.lots_of(recs[-1] if recs else None)
            now = self.clock()
            seen = self.unlock_seen.get(self.k.id, {})
            keep = [x for x in lots if x["until"] is None or notary.free_at(x, (seen.get(x["id"]) or [None])[0]) > now]
            if len(keep) == len(lots):
                raise Rejected("format", "Nothing to collect yet")
            if self.k.id in self.slashes:
                raise Rejected("fraud", "This stake was slashed: it stays locked")
            return self._stake_statement(keep)

    def take_slash(self, p) -> bool:
        """An equivocation proof against a confirmer (two votes, one slot, two versions): its stake is locked forever and
        its weight is 0 from the epoch after the votes. Only proofs this ledger can verify itself count."""
        if not notary.check_equivocation(p, self.network):
            return False
        with self.lock:
            acc = p["notary"]
            if acc in self.slashes and self.slashes[acc]["epoch"] <= p["epoch"]:
                return False
            if acc not in self.stakes and self.incoming.get(acc, 0) <= 0 and not any(k[0] == acc for k in self.stake_wait):
                # never funded and never staked here: the proof is noise (bounds the store like _add_proof). A staker
                # whose statement is parked (stake_wait, _recheck_stakes) or whose money this list knows is slashed
                # even without a record right now (audit dc24, finding 9)
                return False
            self.slashes[acc] = deepcopy(p)
            self._j("x", self.slashes[acc])
            self._committees.clear()
            return True

    def live_epochs(self):
        """«stake:live» (task 4616, docs/REWARD.md §25): notary.LIVE_EPOCHS in a network whose genesis name carries the
        tag (a statement weighs only that long), None in every other network (for ever, as before). Only from the name."""
        from . import fairnet
        return notary.LIVE_EPOCHS if fairnet.stake_live(self.g) else None

    def committee(self, epoch=None) -> notary.Committee:
        """The confirmers of an epoch with their weight, derived from the stake records (same records = same committee)."""
        e = self.now_epoch() if epoch is None else int(epoch)
        with self.lock:
            c = self._committees.get(e)
            if c is None:
                c = notary.build_committee(self.network, e, self.stakes, self.slashes, self.live_epochs())
                if len(self._committees) > 64:
                    self._committees.clear()
                self._committees[e] = c
            return c

    def cp_committee(self, epoch=None) -> notary.Committee:
        """Who certifies a CHECKPOINT (task fed9): the stakers of the epoch (more than 2/3 of the stake, as before) AND at
        least two thirds of the chip places this node remembers from the last day (notary.CheckpointCommittee, the places
        from `places_hook`, set by the node to rounds.remembered_places). Without a hook (no beacon here: tests, a ledger
        on its own) the stake committee itself; with a hook always the checkpoint committee, `lone` while it remembers
        fewer than notary.MIN_PLACES places (task 0242: no vote from here then, vote_checkpoint; with none the stake alone
        still decides what a brand-new node ACCEPTS, §30 item 4). A new committee object each call: the places move with
        the beacon, the stake part is the cached committee of the epoch."""
        stake = self.committee(epoch)
        hook = self.places_hook
        if hook is None:
            return stake
        try:
            placed = hook() or {}
        except Exception:   # noqa: BLE001 - the beacon is never a reason not to checkpoint
            placed = {}
        return notary.CheckpointCommittee(stake, placed)

    def lone_places(self) -> bool:
        """True while this node remembers fewer than notary.MIN_PLACES distinct chip places (task 0242): it gives no
        checkpoint vote and collects no checkpoint; False without a hook."""
        return bool(getattr(self.cp_committee(), "lone", False))

    def reward_stakes(self, epoch=None) -> dict:
        """The stakers taking part in the round reward of an epoch, {account: stake}, 0 included (notary.stake_weights;
        what lottery.settle takes as `stakes`)."""
        e = self.now_epoch() if epoch is None else int(epoch)
        with self.lock:
            return notary.stake_weights(e, self.stakes, self.slashes, self.live_epochs())

    def committee_active(self) -> bool:
        """True once anybody holds a stake in the current epoch's committee: from then on certificates rule."""
        return self.committee().active

    def is_notary(self, account=None) -> bool:
        return (account or self.k.id) in self.committee().weights

    def vote_for(self, q: dict, key: SigningKey, epoch=None):
        """My vote as a confirmer for this receipt, or None: not in the committee, malformed, payer blocked, another version
        of the slot held here, not covered. Voting records the version here (first version wins = voted once per slot)."""
        c = self.committee(epoch)
        if key.id not in c.weights or not isinstance(q, dict):
            return None
        try:
            self._check_format(q, c.epoch)
        except Rejected:
            return None
        if q["from"] == reward.RULE_ACCOUNT or q["from"] == self.g["issuer"]:
            return None
        rid, com = receipt_id(q), commitment(q)
        with self.lock:
            if q["from"] in self.blocked or self._settled(q):
                return None
            # one vote per slot per epoch, remembered (task dc24, finding 3): the list alone did not keep that promise
            # once a certificate for another version replaced the one voted for here (take_cert), and the second
            # signature was a valid equivocation proof against an honest confirmer
            vk = f"{rid}@{c.epoch}"
            mine = self.voted.get(vk)
            if mine is not None and mine != com:
                return None
            old = self.redeemed.get(rid)
            if old is not None:
                if receipt_text(old) != receipt_text(q):
                    self._conflict(old, q)
                    return None
            else:
                if q["from"] in self.bound and not self.complete(q):
                    return None
                if not self._covered(q):
                    return None
                self._record(q)
            if mine is None:
                self.voted[vk] = com
                self._j("o", vk, com)
                if len(self.voted) > 8192:
                    self._prune_voted(c.epoch)
            return notary.sign_vote(key, self.network, c.epoch, rid, com)

    def _prune_voted(self, now_e: int):
        """Vote records of epochs that are over: a vote is only ever made for the current epoch (vote_for with the
        node's clock), and an equivocation needs two votes of ONE epoch, so a record is needed only while its epoch
        can still be voted in. Kept for two more epochs for clocks that lag."""
        for k in [k for k in self.voted if int(k.rsplit("@", 1)[1]) < now_e - 2]:
            del self.voted[k]

    def _cert_for(self, cert, q: dict, own_state=False) -> bool:
        """A valid certificate for exactly this receipt: same subject, checked against the committee OF ITS EPOCH, and that
        epoch is recent. From the network (own_state False) the epoch must be at least max(the adopted checkpoint's
        epoch, now - notary.CERT_FRESH_EPOCHS): security audit 6373, C1/C8 (task 3812): with the 21-day window whoever
        held more than 2/3 of the stake in ANY epoch of three weeks could certify any receipt today with that epoch.
        Honest effect: a payment that arrives with an older certificate waits as an offline payment until the current
        committee certifies it again (the node asks: _ask_certs_for_waiting). From my own saved state (own_state True,
        the constructor) the 21 days (CERT_EPOCHS_BACK) still hold: this node checked those certificates when they
        were fresh."""
        s = notary.subject(cert)
        if s is None or s[0] != receipt_id(q) or s[1] != commitment(q) or type(cert.get("epoch")) is not int:
            return False
        now_e = self.now_epoch()
        if own_state:
            floor = now_e - notary.CERT_EPOCHS_BACK
        else:
            floor = now_e - notary.CERT_FRESH_EPOCHS
            if self.checkpoint is not None:
                floor = max(floor, int(self.checkpoint["checkpoint"]["epoch"]))
        if cert["epoch"] < floor or cert["epoch"] > now_e + 1:
            return False
        return notary.check_cert(cert, self.committee(cert["epoch"]))

    def _cert_equivocations(self, held, cert):
        """Security audit 6373 (26.12.2026): a second certificate for the same receipt id with ANOTHER commitment was
        dropped silently, so a confirmer that certified two versions of one payment (the two certificates travel apart)
        kept its stake. Every confirmer that signed both is slashed by the pair of its votes (notary.equivocation); the
        proofs wait in new_slashes for the node to spread (node._spread_new_slashes)."""
        try:
            if not isinstance(cert.get("votes"), list) or commitment(held["receipt"]) == commitment(cert["receipt"]):
                return
            mine = {v["notary"]: v for v in held.get("votes", []) if isinstance(v, dict) and "notary" in v}
        except (KeyError, TypeError):
            return
        for v in cert["votes"][:4096]:
            old = mine.get(v.get("notary")) if isinstance(v, dict) else None
            p = notary.equivocation(old, v, self.network) if old is not None else None
            if p and self.take_slash(p):
                self.new_slashes.append(p)

    def pop_new_slashes(self) -> list:
        with self.lock:
            out, self.new_slashes = self.new_slashes, []
        return out

    def _keep_cert(self, cert):
        rid = receipt_id(cert["receipt"])
        if rid in self.certs:
            return False
        if len(self.certs) >= CERTS_MAX:
            for k in list(self.certs)[:len(self.certs) - CERTS_MAX + 1]:
                del self.certs[k]
        self.certs[rid] = deepcopy(cert)
        self._j("c", self.certs[rid])
        self.fresh_certs.append(self.certs[rid])
        q = self.redeemed.get(rid)
        if q is not None and rid not in self.final_ids:   # recorded before its certificate: certified cover now (audit 6373 C5)
            self.cert_in[q["to"]] = self.cert_in.get(q["to"], 0) + q["amount"]
        return True

    def take_cert(self, cert, own_state=False) -> bool:
        """A receipt certificate from gossip (or my own collection): checked, kept, the receipt recorded in the certified
        version (a different UNCERTIFIED version heard first is replaced: the confirmers settled the slot; a certified one
        never, see _cert_equivocations) and, if it is to me, secure. `own_state`: the constructor replaying my saved
        certificates (the long window of _cert_for); everything from the network comes without it. Returns True when it
        was new here."""
        if not isinstance(cert, dict) or not isinstance(cert.get("receipt"), dict):
            return False
        q = cert["receipt"]
        if not valid_account(q.get("from")) or not _whole(q.get("counter")):
            return False   # before receipt_id: a payer nested thousands deep made its text a RecursionError (fuzzing 29.12.2026)
        try:
            held = self.certs.get(receipt_id(q))
            if held is not None:               # gossip brings each certificate from every neighbour: no second check
                self._cert_equivocations(held, cert)   # of all its signatures (py-spy 15.12., task ada7); but two
                return False                   # certificates for one slot name the confirmers that signed both (audit 6373)
        except (KeyError, TypeError, ValueError):   # ValueError: a receipt text that has no byte form (fuzzing 29.12.2026)
            return False
        try:
            # a later rule counts by the certificate's epoch (the same for every node); _cert_for checks the votes of it
            self._check_format(q, cert["epoch"] if type(cert.get("epoch")) is int else None)
        except Rejected:
            return False
        if q["from"] in (reward.RULE_ACCOUNT, self.g["issuer"]) or not self._cert_for(cert, q, own_state):
            return False
        rid = receipt_id(q)
        with self.lock:
            if rid in self.certs or self._settled(q):   # settled again under the lock (a checkpoint in between)
                return False
            old = self.redeemed.get(rid)
            lost = None
            if old is not None and receipt_text(old) != receipt_text(q):
                self._conflict(old, q)
                self._unrecord(old)
                lost, old = old["to"], None
            self._keep_cert(cert)
            if old is None:
                self._record(q, checked=q["to"] == self.k.id)
            elif q["to"] == self.k.id:
                self._make_final(q)
            if q["to"] == self.k.id:
                self.waiting = [w for w in self.waiting if receipt_id(w) != rid]
            if lost is not None:
                self._recheck_stake(lost)   # a stake the replaced version covered (audit dc24, finding 8)
            return True

    def take_fresh_certs(self) -> list:
        with self.lock:
            fresh, self.fresh_certs = self.fresh_certs, []
            return fresh

    def cert_info(self, rid: str):
        """For the app: how many confirmers signed this receipt and how much of the stake they held."""
        with self.lock:
            c = self.certs.get(rid)
            if c is None:
                return None
            com = self.committee(c["epoch"])
            hit = self._cert_w.get(rid)
            if hit is not None and hit[0] is c:   # the weight of a kept certificate does not change: checked once
                w = hit[1]
            else:
                w = notary.cert_weight(c, com)
                self._cert_w[rid] = (c, w)
                if len(self._cert_w) > 4096:
                    del self._cert_w[next(iter(self._cert_w))]
            return {"votes": len(c["votes"]), "epoch": c["epoch"], "weight": w, "total": com.total,
                    "share": round(w / com.total, 4) if com.total else 0}

    def _unrecord(self, q: dict):
        """Take one recorded receipt out of the accounting (only when a certificate replaces the version heard first)."""
        rid = receipt_id(q)
        self._j("u", rid)
        self.redeemed.pop(rid, None)
        self.incoming[q["to"]] = self.incoming.get(q["to"], 0) - q["amount"]
        self.outgoing[q["from"]] = self.outgoing.get(q["from"], 0) - q["amount"]
        if reward.is_mint(q):
            r = q["chip"]["round"]
            self.minted_round[r] = self.minted_round.get(r, 0) - q["amount"]
        b = self.bound.get(q["from"])
        if b is not None and q["counter"] >= b["v0"]:
            self.chip_out[q["from"]] = self.chip_out.get(q["from"], 0) - q["amount"]
        if rid in self.final_ids:
            self.final_ids.discard(rid)
            self.final_in[q["to"]] = self.final_in.get(q["to"], 0) - q["amount"]
        elif rid in self.certs:
            self.cert_in[q["to"]] = self.cert_in.get(q["to"], 0) - q["amount"]
        self.checked.discard(rid)
        self.vouches.pop(rid, None)

    # --- Checkpoints: the certified state per account; receipts before it are deleted (owner 14.12. 20:47) ---
    def checkpoint_body(self, epoch: int):
        """The state every confirmer can derive alike at the end of `epoch` - 1: per account incoming, outgoing and next
        number from the genesis, the checkpoint before, the certified receipts of earlier epochs, chip receipts and rule
        receipts; plus the stake records and slashes. Receipts heard only by gossip are NOT in it (nodes differ there).
        Every account is in it (security audit 6373, A3): a body too big for one frame (CP_BODY_BYTES_MAX) is not built
        at all (None, cp_refused), never cut; the same test on every node, so nobody votes for a cut state."""
        with self.lock:
            acc = {a: list(v) for a, v in self.base.items()}
            # per payer the settled numbers; the next number is the first GAP above the base (an unsettled receipt in
            # between keeps that payer's frontier, so an offline payment that waits for its certificate is never cut off)
            settled = {}
            rule, rule_rows = reward.RULE_ACCOUNT, []
            bound = self.rule_round_bound(epoch)
            for rid, q in self.redeemed.items():
                c = self.certs.get(rid)
                if reward.is_rule(q):
                    # the rule account's receipts are numbered round << 32 | index, with gaps between rounds: they are
                    # settled by ROUND (every round whose settlement lies before this epoch), not by the gap walker below
                    # (audit 16.12.2026 W2, task e6fa: the walker never passed round 0, so no checkpoint ever carried a
                    # round reward after the first one, and a node starting from a checkpoint held every relay for poorer)
                    if q["chip"]["round"] <= bound:
                        rule_rows.append(q)
                    continue
                if (q["from"] == self.g["issuer"] or (q["chip"] is not None and q["from"] in self.bound)
                        or (c is not None and c["epoch"] < epoch)):
                    settled.setdefault(q["from"], {})[q["counter"]] = q
            for f, byn in settled.items():
                n = acc.get(f, [0, 0, 0])[2]
                while n in byn:
                    q = byn[n]
                    acc.setdefault(f, [0, 0, 0]); acc.setdefault(q["to"], [0, 0, 0])
                    acc[q["to"]][0] += q["amount"]
                    acc[f][1] += q["amount"]
                    acc[f][2] = n + 1
                    n += 1
            if rule_rows or bound >= 0:
                acc.setdefault(rule, [0, 0, 0])
                for q in sorted(rule_rows, key=lambda q: q["counter"]):
                    if q["counter"] < acc[rule][2]:
                        continue   # already inside the base of the checkpoint before
                    acc.setdefault(q["to"], [0, 0, 0])
                    acc[q["to"]][0] += q["amount"]
                    acc[rule][1] += q["amount"]
                acc[rule][2] = max(acc[rule][2], (bound + 1) << reward.COUNTER_SHIFT)
            body = {"network": self.network, "epoch": int(epoch),
                    "accounts": dict(sorted(acc.items())),
                    # ONE record per account: the statement that defines its weight in this epoch (notary.latest_before).
                    # Every held record went in before task dc24, and take_stake drops a statement older than the newest
                    # it holds: with «stake:live» renewals every 2 h a node that missed one derived another digest for up
                    # to 16 h (eight records) and no checkpoint passed (audit dc24, finding 7)
                    "stakes": sorted((s for s in (notary.latest_before(recs, epoch) for recs in self.stakes.values())
                                      if s is not None), key=lambda s: (s["account"], s["t"])),
                    "slashes": sorted((p for p in self.slashes.values() if p["epoch"] < epoch), key=lambda p: p["notary"])}
            if len(acc) > CP_ACCOUNTS_WARN // 2:   # the exact size only when it could matter (a body of a few accounts never does)
                size = len(canonical(body))
                if size > CP_BODY_BYTES_MAX:
                    self.cp_refused = (int(epoch), f"checkpoint body of {len(acc)} accounts is {size} bytes, more than one frame "
                                                   f"carries ({CP_BODY_BYTES_MAX}); no account is cut, the body is not built "
                                                   "(paging the body is the follow-up, docs/NOTARY.md)")
                    return None
            return body

    def rule_round_bound(self, epoch: int) -> int:
        """The last round whose settlement (two rounds later plus the settle delay) lies before `epoch` begins: its rule
        receipts are settled everywhere that follows the rule and go into the checkpoint of `epoch`; -1 = none yet."""
        from . import fairnet
        g = self.g
        if g.get("kind") != "fair" or type(g.get("start")) is not int:
            return -1
        rs = fairnet.round_s(g)
        t = int(epoch) * notary.EPOCH_S - 2 * rs - min(30, rs // 4) - 1
        return reward.round_of(t, g["start"], rs)

    def rule_pruned_round(self) -> int:
        """Rounds up to this one are inside the adopted checkpoint's base: their rewards are counted there and may never
        be minted again here (a late round certificate for such a round is refused)."""
        nxt = self.base.get(reward.RULE_ACCOUNT, [0, 0, 0])[2]
        return (nxt >> reward.COUNTER_SHIFT) - 1 if nxt else -1

    def vote_checkpoint(self, key: SigningKey, epoch: int):
        """My vote for the checkpoint of `epoch` (as a confirmer of that epoch): never two digests for one epoch, and only
        for this epoch and its neighbours (night shift 15.12., task 096e: votes for far epochs pushed this epoch's record
        out of `cp_voted`, a second ask then got a second digest = an equivocation proof against an honest confirmer)."""
        now_e = self.now_epoch()
        if type(epoch) is not int or not now_e - 1 <= epoch <= now_e + 1:
            return None
        c = self.cp_committee(epoch)   # stakers and remembered chip places (task fed9)
        if key.id not in c.weights or getattr(c, "lone", False):   # task 0242: fewer than two places known: no vote from here
            return None
        rid = notary.cp_rid(epoch)
        with self.lock:
            digest = self.cp_voted.get(rid)
            if digest is None:
                body = self.checkpoint_body(epoch)
                if body is None:   # too big for one frame: no vote, no cut (audit 6373 A3)
                    return None
                digest = notary.cp_commitment(body)
                self.cp_voted[rid] = digest
                self._j("v", rid, digest)
                self.cp_bodies[rid] = body
                for k in [k for k in self.cp_voted if int(k[len(notary.CP_PREFIX):]) < now_e - 64]:
                    del self.cp_voted[k]   # only records far in the past go; the window above never reaches them
                for k in [k for k in self.cp_bodies if k not in self.cp_voted or int(k[len(notary.CP_PREFIX):]) < now_e - 2]:
                    del self.cp_bodies[k]
            return notary.sign_vote(key, self.network, c.epoch, rid, digest)

    def voted_body(self, epoch: int):
        """The checkpoint body my vote of `epoch` speaks about, or a fresh one. A confirmer often votes first on another
        confirmer's ask; its own round later must build the certificate on THAT body, not on a newer state (night shift
        15.12., task 096e: a certificate that arrived in between made the fresh body differ from every vote, «100000 of
        100000 on mine» and still no checkpoint)."""
        rid = notary.cp_rid(epoch)
        with self.lock:
            body, digest = self.cp_bodies.get(rid), self.cp_voted.get(rid)
            if body is not None and digest == notary.cp_commitment(body):
                return deepcopy(body)
            return self.checkpoint_body(epoch)

    def adopt_checkpoint(self, cert, trusted=False) -> bool:
        """A checkpoint certificate: checked against the committee of its epoch (or `trusted`: my own saved state, or a
        new device taking its first checkpoint from an own device / a contact). The receipts before it are deleted, the
        account state it fixes becomes the base. Returns True when adopted."""
        if not isinstance(cert, dict) or not isinstance(cert.get("checkpoint"), dict):
            return False
        body = cert["checkpoint"]
        try:
            if not _whole(body["epoch"]):
                return False   # int(-inf) raised OverflowError, int("12") would accept a text (fuzzing 29.12.2026)
            e = body["epoch"]
            accounts = body["accounts"]
            if body["network"] != self.network or not isinstance(accounts, dict):
                return False
            for a, v in accounts.items():
                if not (valid_account(a) and isinstance(v, list) and len(v) == 3 and all(_whole(x) and x >= 0 for x in v)):
                    return False
        except (KeyError, TypeError, ValueError):
            return False
        with self.lock:
            if self.checkpoint is not None and self.checkpoint["checkpoint"]["epoch"] >= e:
                return False
            if e > self.now_epoch() + 1:
                return False   # a checkpoint from the future would block every honest one until then (task 096e)
            slashes = body.get("slashes") or []   # null or a non-list from a stranger: nothing to take (fuzzing 29.12.2026)
            for p in (slashes if isinstance(slashes, list) else []):   # equivocation proofs check themselves: they only
                self.take_slash(p)                                     # ever remove weight
            # the certificate is checked against the committee from the statements I ALREADY hold; the stakes inside
            # the checkpoint count only after that (night shift 15.12., task 096e: a forged checkpoint smuggled in an
            # uncovered stake of a stranger, which then outweighed the whole committee)
            if not trusted and not notary.check_cert(cert, self.cp_committee(e)):
                return False   # more than 2/3 of the stake AND two thirds of the remembered chip places (task fed9)
            cp_t = min(int(self.clock()), e * notary.EPOCH_S)   # the network vouched for these statements by this epoch (C4)
            for s in body.get("stakes", []):
                self.take_stake(s, check_cover=False, seen_t=cp_t)
            self.checkpoint = deepcopy(cert)
            self.log_full = self.log is not None
            self.base = {a: list(v) for a, v in accounts.items()}
            # rebuild the accounting: base + every receipt from the checkpoint on; older receipts go
            keep = [q for q in self.redeemed.values() if q["counter"] >= self.base.get(q["from"], [0, 0, 0])[2]]
            was_final = {receipt_id(q) for q in keep} & self.final_ids
            self.redeemed, self.incoming, self.outgoing, self.chip_out = {}, {}, {}, {}
            self.minted_round, self.cert_in = {}, {}
            self.final_in, self.final_ids = {}, set()
            for a, (inc, out, _n) in self.base.items():
                self.incoming[a], self.outgoing[a], self.final_in[a] = inc, out, inc
            for q in sorted(keep, key=lambda q: q["counter"]):
                self._record(q, checked=receipt_id(q) in was_final)
            kept = set(self.redeemed)
            self.checked = {rid for rid in self.checked if rid in kept}
            self.certs = {rid: c for rid, c in self.certs.items() if rid in kept}
            self.vouches = {rid: v for rid, v in self.vouches.items() if rid in kept}
            self.waiting = [w for w in self.waiting if w["counter"] >= self.base.get(w["from"], [0, 0, 0])[2]]
            self.proofs = {pid: p for pid, p in self.proofs.items()
                           if p["a"]["counter"] >= self.base.get(p["a"]["from"], [0, 0, 0])[2]}

            def live(pid):   # the proof id names the disputed number: a block outlives its dropped body (task dc24)
                acc, _, n = pid.rpartition(":")
                return n.isdigit() and int(n) >= self.base.get(acc, [0, 0, 0])[2]
            self.blocked = {a: pid for a, pid in self.blocked.items() if live(pid)}
            self._prune_voted(self.now_epoch())
            if self.k.id in self.base:
                self.counter = max(self.counter, self.base[self.k.id][2])
            if self.log is not None:   # not while the constructor rebuilds (the saved list is not back yet: __init__)
                self._recheck_stakes()
            return True

    def _recheck_stakes(self):
        """After a checkpoint: every held stake statement is checked again against the new base plus the list, exactly
        the test that admitted it (take_stake: lots <= _stake_cover); an uncovered one goes back to stake_wait and
        returns when its money shows up (retry_stakes). Phone A, 22.12.2026 (task 5874): its first checkpoint deleted
        the round rewards it had derived for the «Phone A» phone's account, but that account's stake statement (19.4 EB,
        covered only by those forked rewards) stayed, so its committee was {PC 56 %, Phone A 44 %} and no certificate of
        the PC alone passed there any more. No new attack surface: the list this runs on is either the certified state
        (the checkpoint carries more than 2/3 of the stake, the confirmers themselves fixed every staker's coverage in
        it) or the first checkpoint taken on trust from an own device / a contact (the assumption that already covers
        the whole base); a staker whose money is in that state stays covered, and a statement is never discarded, only
        parked as when it first arrived before its money."""
        with self.lock:
            return [acc for acc in list(self.stakes) if self._recheck_stake(acc)]

    def _recheck_stake(self, acc) -> bool:
        """The admission test of take_stake for ONE account on the current base + list; an uncovered statement is parked
        in stake_wait. Also run when a certified version replaces the receipt that covered a stake (_unrecord in
        take_cert / accept): before task dc24 the weight survived until the next checkpoint (audit finding 8)."""
        recs = self.stakes.get(acc)
        s = recs[-1] if recs else None
        if s is None:
            self.stakes.pop(acc, None)
            return False
        if sum(x["amount"] for x in notary.lots_of(s)) <= self._stake_cover(acc):
            return False
        del self.stakes[acc]
        self._park_stake(acc, s)
        self._committees.clear()
        self.log_full = self.log is not None
        return True

    def _share_text(self, c) -> float:
        """My part of the stake this device counts, with four SIGNIFICANT digits (never 0 for a weight above 0: the laptop's
        65 million BYTE against 4.37 ZB are 1.5e-14, «0 %» read as «nothing», task a256). Four decimal places (up to
        1.1.2027) turned 0.000123 into 0.0001 and everything below 0.00005 into a made-up 1e-9, so the app's exact share
        (ui/unit.js fmtShare, two significant digits, owner 1.1.2027 14:26) read «0.01 %» for 0.012 % and «0.0000001 %»
        for 0.0012 % (task 3527)."""
        return share_of(c.weights.get(self.k.id, 0), c.total)

    def parked_foreign(self) -> dict:
        """Stake statements of OTHER accounts waiting here for money my list does not hold (the app: «N other stakers
        claim … this device cannot verify»); under the ledger lock (task 7f64: the node's third resync trigger reads it)."""
        with self.lock:
            return self._parked_foreign()

    def _parked_foreign(self) -> dict:
        """Stake statements of OTHER accounts waiting here for their money (stake_wait): their number and the sum they
        claim to lock. Under the lock of the caller."""
        acc = {}
        for (a, _t), s in self.stake_wait.items():
            if a != self.k.id:
                acc[a] = max(acc.get(a, 0), sum(x["amount"] for x in notary.lots_of(s)))
        return {"accounts": len(acc), "amount_text": str(sum(acc.values()))}

    def stake_state(self) -> dict:
        """For /api/status: my stake, the committee of this epoch and my part in it."""
        with self.lock:
            recs = self.stakes.get(self.k.id, [])
            s = recs[-1] if recs else None
            c = self.committee()
            nxt = self.committee(c.epoch + 1)
            now = self.clock()
            seen = self.unlock_seen.get(self.k.id, {})
            lots = [dict(x, state="slashed" if self.k.id in self.slashes else notary.lot_state(x, now, (seen.get(x["id"]) or [None])[0]),
                         free_at=notary.free_at(x, (seen.get(x["id"]) or [None])[0]),
                         amount_text=str(x["amount"])) for x in notary.lots_of(s)]
            # `locked_text` / `amount_text`: exact digits for the app (task 909d, finding G1: a stake of 209.55 EB is above
            # 2^53 units, JSON hands the app a float «2.0955e+22» and History read «0.02 B of it locked for staking»)
            return {"locked": self.locked(), "locked_text": str(self.locked()), "amount": s["amount"] if s else 0,
                    "amount_text": str(s["amount"] if s else 0), "since": s["t"] if s else None,
                    "until": s["until"] if s else None, "slashed": self.k.id in self.slashes,
                    "lots": lots,   # several stakes side by side (owner 16.12.2026): id, amount, t, until, state
                    "active": sum(x["amount"] for x in lots if x["state"] in ("active", "slashed")),
                    "unlocking": sum(x["amount"] for x in lots if x["state"] == "unlocking"),
                    "free": sum(x["amount"] for x in lots if x["state"] == "free"),
                    "available": self.available(), "available_text": str(self.available()),   # exact digits for the app
                    "in_committee": self.k.id in c.weights, "share": self._share_text(c),
                    "next_in_committee": self.k.id in nxt.weights,
                    # the stake view of THIS device, named (task a256, 31.12.2026: the phones read «100 % of all stakes» on
                    # an island, the laptop «0 %» for a share of 1.5e-14): how many stakers this device counts, how many
                    # other accounts claim a stake it cannot verify (parked in stake_wait: their money is not in its list)
                    # and whether it stands alone with its own stake while others claim one (an island, not the network)
                    "stakers_seen": len(c.weights), "parked_foreign": self._parked_foreign(),
                    "alone": bool(c.weights) and set(c.weights) == {self.k.id} and bool(self._parked_foreign()["accounts"]),
                    "committee": c.state(), "epoch_ends": (c.epoch + 1) * notary.EPOCH_S,
                    "stakers": len(self.stakes), "certs": len(self.certs),
                    "checkpoint": self.checkpoint["checkpoint"]["epoch"] if self.checkpoint else None,
                    "min_stake": notary.MIN_STAKE, "unbond_s": notary.UNBOND_S,
                    "cp_refused": self.cp_refused,   # (epoch, why) when a checkpoint body was too big for one frame (audit 6373 A3)
                    # «stake:live» (task 4616): does my statement still count, when was it made, how long one counts
                    "live": {"on": self.live_epochs() is not None, "epochs": notary.LIVE_EPOCHS, "renew_epochs": notary.RENEW_EPOCHS,
                             "last": notary.epoch_of(s["t"]) if s else None, "age": self.stake_age(),
                             "weight_paused": bool(self.live_epochs() is not None and s and s["until"] is None and s["amount"]
                                                   and not notary.fresh(s, c.epoch, self.live_epochs()))}}
