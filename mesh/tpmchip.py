"""Purse in the PC's TPM for the running node (docs/TPM-PURSE.md): no offline double spend, no upper limit, no blocklist.

An account is *bound* to one TPM counter (mesh/roots/tpm_purses.json, shipped with the code, signed by the account key;
since task 96c3 also a binding stamped by the TPM that travels by gossip, Book below).
From the binding on, every receipt of that account carries a TPM spend proof and its number (counter) IS a value of the
TPM counter: Hash(receipt text) -> NV_Read = v-1 -> NV_Increment in one exclusive audit session, the digest signed by
the enrolled AK (mesh/tpmproof.py, the check of byte-fieldtest). The counter never goes back, so for every number there
is exactly one receipt; a receipt without proof from a bound account is invalid.

The recipient checks offline: proof, and the payer's *complete* outgoing history since the binding (every number from
v0 up to this one, each with its own proof; the payment carries them along). Spent = out_before (fixed in the binding)
+ that history; it must be covered by what the recipient knows the account received. A restored app state gets no proof
for a used number (the TPM refuses), a forged history has a gap (no proof for the missing number), so the same money
cannot be accepted twice, by the same recipient or by two recipients offline.

The PC signs through the elevated helper (tools/tpm_helper): Windows blocks GetSessionAuditDigest for standard users.
"""
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid

from . import tpmproof as tp
from .crypto import canonical, verify

ROOTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "roots")
BINDINGS_FILE = os.path.join(ROOTS, "tpm_purses.json")
KIND = "tpm"
TASK = r"\BYTE\TPM-Helper"
SPOOL = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "BYTE-TPM")
HISTORY_MAX = 2000     # receipts a payment may carry along (the history grows with every payment of the purse)


class ChipError(Exception):
    pass


# ---------- binding ----------
def binding_text(b: dict) -> bytes:
    return b"BYTE-tpm-purse|" + canonical({k: b[k] for k in ("account", "network", "ak_public", "counter_public", "v0",
                                                              "out_before", "before")})


def check_binding(b: dict, trusted=None, stamped=False) -> dict:
    """Raises ChipError unless the binding is signed by its account, its AK is enrolled against a TPM EK certificate and
    its index is a TPM hardware counter. A binding with a `stamp` (always one that travels by gossip, stamped=True) must
    also carry the TPM's own proof that value v0-1 of that counter was spent on exactly this binding text: only the
    holder of the TPM can make it, and it shows that the counter stood at v0-2 when the account was bound."""
    try:
        if not verify(b["account"], binding_text(b), b["sig"]):
            raise ChipError("binding not signed by the account")
        akpub, cpub = bytes.fromhex(b["ak_public"]), bytes.fromhex(b["counter_public"])
        tp.ak_key(akpub)
        tp.check_counter(cpub)
        if type(b["v0"]) is not int or not 1 <= b["v0"] < 2**63 or type(b["out_before"]) is not int or b["out_before"] < 0:
            raise ChipError("binding numbers out of range")
        if not isinstance(b["before"], list) or not all(isinstance(x, str) for x in b["before"]):
            raise ChipError("binding list malformed")
        if stamped or "stamp" in b:
            if not (isinstance(b.get("stamp"), str) and re.fullmatch(r"(?:[0-9a-f]{2})+", b["stamp"])):
                raise ChipError("binding without the TPM's stamp")
            if b["v0"] < 2:
                raise ChipError("stamped binding needs v0 >= 2")
            tp.verify_spend(tp.proof_of(b["stamp"]), binding_text(b), akpub, cpub, b["v0"] - 1)
    except (KeyError, ValueError, TypeError, tp.Bad) as e:
        raise ChipError(f"binding malformed: {e}") from e
    trusted = tp.trusted_aks() if trusted is None else trusted
    if tp.name_of(akpub).hex() not in trusted:
        raise ChipError("AK of the binding is not enrolled against a TPM EK certificate")
    return {"ak_public": akpub, "counter_public": cpub}


def make_binding(account, network: str, ak_public: bytes, counter_public: bytes, v0: int, out_before: int,
                 before: list, stamp=None) -> dict:
    """Signed by the account key: from number v0 on, every receipt of this account carries a proof of this TPM counter.
    stamp(text, value) -> proof hex (HelperChip.proof): the TPM spends value v0-1 on the binding text (gossip needs it)."""
    b = {"account": account.id, "network": network, "ak_public": ak_public.hex(), "counter_public": counter_public.hex(),
         "v0": int(v0), "out_before": int(out_before), "before": sorted(before)}
    b["sig"] = account.sign(binding_text(b))
    if stamp is not None:
        b["stamp"] = stamp(binding_text(b), int(v0) - 1)
    return b


def ready(b: dict, trusted=None, stamped=False) -> dict:
    """The checked binding as the ledger uses it."""
    return dict(b, **check_binding(b, trusted, stamped), before_set=set(b["before"]))


def load_bindings(network: str, path=BINDINGS_FILE, trusted=None) -> dict:
    """account -> binding (only valid ones of this network)."""
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return {}
    out = {}
    for b in raw.get("purses", []) if isinstance(raw, dict) else []:
        if isinstance(b, dict) and b.get("network") == network:
            try:
                out[b["account"]] = ready(b, trusted)
            except ChipError:
                continue
    return out


# ---------- bindings by gossip (task 96c3): bind without a new build ----------
#
# Up to 0.76 a binding reached a node only inside the build (mesh/roots/tpm_purses.json): a new network had no checked
# chip until everything was built again, and the re-binding of 17.12.2026 (v0 778) had to be copied to four devices by
# hand. Now a STAMPED binding is a self-contained record: the account signs it, the TPM spends value v0-1 on its text
# (check_binding), and every node checks it itself, keeps it in data_dir/STORE (per network, mesh/network.BOUND), hands
# it to every new link and passes it on (message "tpm_bind", mesh/node.py). The bundled file stays the first source.
#
# The AK record travels inside the binding (field "ak", tpmproof.ak_record: AK public area, EK certificate, EK chain):
# every node checks what it can by itself (tpmproof.check_ak_record) and refuses a binding whose record is broken or
# names another AK. What no record can carry is the AK's ENROLLMENT: credential activation (tpmproof.make_credential)
# convinces only the one who chose the secret, so a record cannot prove to a third node that its AK sits in the TPM of
# that EK; the AK must be in tpmproof.trusted_aks (bundled) as before (docs/TPM-PURSE.md «What travels by gossip»).
#
# ONE RULE FOR EVERY NODE, which binding of an account holds (next_ok):
# - the chain is (AK name, counter): an account already bound here keeps its chain; a binding on another TPM or counter
#   is refused (two purses on two counters could spend the same balance twice offline);
# - on the same chain the binding with the higher v0 replaces the older one, and only if it carries the older one on:
#   its `before` contains every fingerprint of the older `before`, and it counts at least as much spent as the older
#   one with the receipts this node holds (out_before + the TPM receipts from v0 on: a re-binding cannot make a node
#   forget money the purse already spent);
# - a binding is refused when it contradicts a receipt of the account this node holds: a receipt below v0 that is not in
#   `before` (it would become invalid, its money free to spend again), a receipt from v0 on without this counter's proof,
#   or more money in the receipts named in `before` than `out_before`.
# Stamps are values of the one counter, so two stamped bindings of a chain never share a v0: the order is the TPM's own.

STORE = "tpm_bindings.json"
GOSSIP_MAX = 256       # records per message
FIELDS = ("account", "network", "ak_public", "counter_public", "v0", "out_before", "before", "sig", "stamp", "note", "ak")


def chain_of(b: dict) -> tuple:
    ak = b["ak_public"]
    cp = b["counter_public"]
    return (tp.name_of(ak if isinstance(ak, bytes) else bytes.fromhex(ak)).hex(),
            (cp if isinstance(cp, bytes) else bytes.fromhex(cp)).hex())


def next_ok(old: dict | None, new: dict, known=()) -> str | None:
    """None if `new` (checked) may hold for its account where `old` (checked or None) holds now, else why not.
    known: the receipts of that account the node holds."""
    if old is not None:
        if chain_of(old) != chain_of(new):
            return "account is bound to another TPM counter"
        if new["v0"] <= old["v0"]:
            return "not newer than the binding held"
        if not set(old["before"]) <= set(new["before"]) or new["out_before"] < old["out_before"]:
            return "does not carry the older binding on"
    from .balance import fingerprint
    named = 0
    for q in known:
        try:
            if q["counter"] < new["v0"]:
                if fingerprint(q) not in new["before_set"]:
                    return f"leaves out receipt number {q['counter']} of the account"
                named += q["amount"]
            else:
                check_proof(q, new)
        except (KeyError, TypeError, ValueError, tp.Bad) as e:
            return f"receipt number {q.get('counter')} does not fit: {e}"
    if named > new["out_before"]:
        return "the receipts named in the binding spend more than out_before"
    if old is not None and spent_under(new, known) < spent_under(old, known):
        return "counts less spent than the binding held"
    return None


def spent_under(b: dict, known) -> int:
    """What the account spent under binding b, as far as these receipts tell (balance.Ledger._spent)."""
    return b["out_before"] + sum(q["amount"] for q in known
                                 if isinstance(q, dict) and type(q.get("counter")) is int and q["counter"] >= b["v0"]
                                 and type(q.get("amount")) is int)


def clean(r) -> dict | None:
    """Only the binding's own fields travel (a note of at most 300 characters)."""
    if not isinstance(r, dict):
        return None
    out = {k: r[k] for k in FIELDS if k in r}
    if "note" in out and not (isinstance(out["note"], str) and len(out["note"]) <= 300):
        del out["note"]
    return out


class Book:
    """The stamped bindings this node took from its own bind_purse, from gossip and from disk (data_dir/STORE).

    held(account) -> the checked binding the ledger uses now (bundled or from here), apply(account, checked) makes a new
    one hold, known(account) -> the receipts of that account the node holds."""

    REFUSED_KEEP = 1000   # memory only: reasons kept for /api/status (an account id costs nothing to make up)

    def __init__(self, network: str, path: str | None, held, apply, known=lambda a: (), trusted=None, lock=None):
        self.network, self.path, self.trusted = network, path, trusted
        self.held, self.apply, self.known = held, apply, known
        self.lock = lock or threading.RLock()   # the ledger's lock: check and apply in one step (one reader per link)
        self.recs = {}     # account -> record
        self.refused = {}  # account -> why the last record of it was refused (shown in /api/status, never spread)
        self._load()

    def _load(self):
        if not self.path:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, ValueError):
            return
        for r in raw.get("recs", []) if isinstance(raw, dict) else []:
            self.take(r, save=False)

    def _save(self):
        if not self.path:
            return
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"recs": list(self.recs.values())}, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def take(self, r, save=True) -> bool:
        """True = new here and now holding (the caller passes it on); refused records are never passed on."""
        r = clean(r)
        if not r or r.get("network") != self.network or not (isinstance(r.get("account"), str)
                                                              and re.fullmatch(r"[0-9a-f]{64}", r["account"])):
            return False
        with self.lock:
            return self._take(r, save)

    def _refuse(self, account, why):
        self.refused.pop(account, None)
        self.refused[account] = why
        while len(self.refused) > self.REFUSED_KEEP:
            self.refused.pop(next(iter(self.refused)))

    def _take(self, r, save):
        old = self.held(r["account"])
        if old is not None and old.get("sig") == r.get("sig") and old.get("stamp") == r.get("stamp"):
            if r["account"] not in self.recs and "stamp" in r:   # the bundled record itself, stamped: keep it to spread
                self.recs[r["account"]] = r
            return False
        try:
            b = ready(r, self.trusted, stamped=True)
            if "ak" in r:
                check_ak(r["ak"], chain_of(b)[0], self.trusted)
        except ChipError as e:
            self._refuse(r["account"], str(e))
            return False
        why = next_ok(old, b, list(self.known(r["account"])))
        if why:
            self._refuse(r["account"], why)
            return False
        self.recs[r["account"]] = r
        self.refused.pop(r["account"], None)
        if save:
            self._save()
        self.apply(r["account"], b)
        return True

    def records(self) -> list:
        return list(self.recs.values())


def check_ak(record, ak_name: str, trusted=None, roots=None) -> dict:
    """The AK record of a binding: well formed, of the binding's AK, its EK chain up to a maker root of EK_ROOTS (task
    fbd3: the PC's record carries the full Intel chain, so every node checks the EK certificate to Intel by itself)."""
    c = tp.check_ak_record(record, trusted, roots)
    if not c["ok"]:
        raise ChipError(c["why"])
    if c["name"] != ak_name:
        raise ChipError("AK record names another AK")
    if not c["ek_issuer_root"]:
        raise ChipError("AK record: the EK chain does not reach a TPM maker root")
    return c


def bundled_ak_record(ak_public: bytes, trusted=None):
    """The AK record of an enrolled AK from the bundled list (tpm_aks.json keeps its public area and EK certificate),
    for bind_purse.py to put into the binding; None if the list has no certificate for it."""
    e = (tp.trusted_aks() if trusted is None else trusted).get(tp.name_of(ak_public).hex()) or {}
    if not (e.get("ak_public") and e.get("ek_cert")):
        return None
    return {"ak_public": e["ak_public"], "ek_cert": e["ek_cert"], "ek_chain": list(e.get("ek_chain") or []),
            "tpm": str(e.get("tpm", ""))[:120]}


def with_store(network: str, data_dir: str, bindings: dict | None = None, trusted=None) -> dict:
    """The bundled bindings of this network plus the stamped ones the node kept in data_dir/STORE, by the same rule: what
    a node hands to its Ledger at the start, so that TPM receipts of a binding it got by gossip count after a restart."""
    out = dict(load_bindings(network, trusted=trusted) if bindings is None else bindings)
    Book(network, os.path.join(data_dir, STORE), out.get, out.__setitem__, trusted=trusted)
    return out


def apply_to_ledger(ledger, account: str, b: dict, chip_factory=None):
    """Make binding b hold in a running ledger, as a start with b in the bundled file would (balance.Ledger.__init__):
    the account's TPM receipts from v0 on, and for my own account the counter and the chip."""
    with ledger.lock:
        ledger.bound[account] = b
        ledger.chip_out[account] = sum(q["amount"] for q in ledger.redeemed.values()
                                       if q.get("from") == account and q.get("counter", -1) >= b["v0"])
        if account == ledger.k.id:
            ledger.counter = max(ledger.counter, b["v0"])
            if ledger.chip is None and chip_factory is not None:
                ledger.chip = chip_factory()
            if ledger.chip is not None:
                ledger.chip.index = int.from_bytes(b["counter_public"][:4], "big")


# ---------- the proof inside a receipt ----------
def signed_text(q: dict) -> bytes:
    """What the TPM binds to the counter value: the receipt text with the chip field lacking its proof."""
    from .balance import receipt_text
    return receipt_text(dict(q, chip={"kind": KIND}))


def check_proof(q: dict, b: dict):
    """Raises tp.Bad unless q carries the TPM's proof that the increment to q['counter'] was bound to exactly q."""
    c = q.get("chip")
    if not isinstance(c, dict) or set(c) != {"kind", "proof"} or c["kind"] != KIND or not isinstance(c["proof"], str):
        raise tp.Bad("receipt of a TPM purse without a TPM proof")
    if not re.fullmatch(r"(?:[0-9a-f]{2})+", c["proof"]):
        raise tp.Bad("proof is not hex")
    tp.verify_spend(tp.proof_of(c["proof"]), signed_text(q), b["ak_public"], b["counter_public"], q["counter"])


# ---------- signing on the PC: the elevated helper ----------
class HelperChip:
    """Talks to the scheduled task \\BYTE\\TPM-Helper (tools/tpm_helper/tpm_helper.py): request file, start the task,
    wait for the answer. Only one payment at a time per process (the ledger lock already serialises them)."""

    def __init__(self, spool=SPOOL, task=TASK, timeout=25.0, start=None, index=None):
        self.spool, self.task, self.timeout, self.index = spool, task, timeout, index   # index: set from the binding
        self.start = start or self._schtasks

    def _schtasks(self):
        flags = 0x08000000 if sys.platform == "win32" else 0     # CREATE_NO_WINDOW
        r = subprocess.run(["schtasks", "/run", "/tn", self.task], capture_output=True, creationflags=flags, timeout=15)
        if r.returncode:     # console code page (850 on this PC): bytes, decoded leniently
            raise ChipError("TPM helper task could not be started: "
                            + (r.stderr or r.stdout).decode("utf-8", "replace").strip()[:200])

    def ask(self, req: dict) -> dict:
        rid = uuid.uuid4().hex
        req_dir, resp = os.path.join(self.spool, "req"), os.path.join(self.spool, "resp", rid + ".json")
        if not os.path.isdir(req_dir):
            raise ChipError("TPM helper not set up (tools/tpm_helper/install_tpm_helper.ps1, one UAC)")
        tmp = os.path.join(req_dir, rid + ".part")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(req, f)
        os.replace(tmp, os.path.join(req_dir, rid + ".json"))
        self.start()
        end = time.time() + self.timeout
        while time.time() < end:
            if os.path.exists(resp):
                try:
                    with open(resp, encoding="utf-8") as f:
                        a = json.load(f)
                    return a
                except (OSError, ValueError):
                    pass
            time.sleep(0.05)
        try:
            os.remove(os.path.join(req_dir, rid + ".json"))
        except OSError:
            pass
        raise ChipError("TPM helper did not answer in time")

    def _req(self, **kw):
        return dict(kw, **({"index": self.index} if self.index is not None else {}))

    def info(self) -> dict:
        a = self.ask(self._req(op="info"))
        if not a.get("ok"):
            raise ChipError(a.get("error", "TPM helper error"))
        return a

    def proof(self, text: bytes, value: int) -> str:
        a = self.ask(self._req(op="spend", text_hash=tp.sha256(text).hex(), value=int(value)))
        if not a.get("ok"):
            raise ChipError(a.get("error", "TPM helper error"))
        p = a["proof"]
        return tp.proof_hex({"attest": p["attest"], "sig": p["sig"]})

    def counter(self) -> int:
        return int(self.info()["value"])
