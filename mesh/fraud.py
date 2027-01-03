"""Fraud proofs for the account ledger (owner 14.12.2026 10:43: a double spend becomes provable, the proof spreads
through the network and blocks the receipt and the key; refines the entry of 11.12. 17:57 «no ban list»: there is
still no list anyone can put names on, only proofs everybody can check for themselves).

A proof is self-contained: two receipts of the same network from the same account with the same number but a different
content, both validly signed by that account. Nobody but the holder of the key can produce such a pair, so the pair proves
the key spent one number twice (a clone, a restored backup, a modified app or a broken chip). What a proof does, wherever
it arrives (mesh/balance.py):

- the key is blocked: no further receipt of it is accepted or absorbed by anyone who holds the proof,
- neither version of the disputed number is accepted or absorbed any more (a holder who already recorded one version keeps
  it, as in the coin model byte/docs/COINS.md «only the affected strand is marked»; who bears that loss is not decided),
- the proof is kept in the ledger state and spread to every neighbour, like the receipts themselves.

Same model as the Rust coin ledger (byte/src/coins.rs `proofs`/`disputed`), built for the account receipts that run on the
devices. A proof needs no chip knowledge: a TPM-bound account that signs two contents for one number is as blocked as a
software vault (the chip proof is irrelevant once the signature alone shows the fraud).
"""
import re

from .crypto import canonical, verify

PROOFS_MAX = 1024          # proofs a node keeps and sends: one per blocked key (its first proof); a full store keeps what it has
PROOF_BYTES_MAX = 64 * 1024   # a receipt inside a proof is small; anything bigger is not evidence but a flood
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")
_FIELDS = ("network", "from", "to", "amount", "counter", "reference", "chip")


class BadProof(Exception):
    pass


def _receipt_text(q: dict) -> bytes:
    """Same bytes as balance.receipt_text (kept here so this module has no import cycle with balance.py)."""
    return b"BYTE-receipt|" + canonical({k: q[k] for k in _FIELDS})


def _signed_receipt(q, network) -> bytes:
    """The receipt is a dict of the right network with a valid signature of its 'from' key; returns the signed bytes."""
    if not isinstance(q, dict) or q.get("network") != network:
        raise BadProof("receipt of another network")
    if not (isinstance(q.get("from"), str) and _HEX64.fullmatch(q["from"]) and isinstance(q.get("sig"), str)
            and _HEX128.fullmatch(q["sig"]) and type(q.get("counter")) is int and q["counter"] >= 0
            and isinstance(q.get("to"), str) and _HEX64.fullmatch(q["to"])
            and type(q.get("amount")) is int and q["amount"] > 0 and isinstance(q.get("reference"), str)
            and (q.get("chip") is None or isinstance(q["chip"], dict))
            and all(k in q for k in _FIELDS)):
        raise BadProof("malformed receipt")
    try:
        text = _receipt_text(q)
    except (TypeError, ValueError) as e:
        raise BadProof("receipt not canonical") from e
    if len(text) > PROOF_BYTES_MAX // 2:
        raise BadProof("receipt too large for a fraud proof")
    if not verify(q["from"], text, q["sig"]):
        raise BadProof("signature does not match")
    return text


def make(a: dict, b: dict) -> dict:
    """The proof out of two receipts; raises BadProof if the pair proves nothing."""
    p = {"network": a.get("network") if isinstance(a, dict) else None, "a": a, "b": b}
    check(p, p["network"])
    return {"network": p["network"], "from": a["from"], "counter": a["counter"], "a": a, "b": b}


def check(p: dict, network: str) -> tuple:
    """Verifies a proof from the network. Returns (account, counter) or raises BadProof."""
    if not isinstance(p, dict) or p.get("network") != network:
        raise BadProof("proof of another network")
    a, b = p.get("a"), p.get("b")
    ta, tb = _signed_receipt(a, network), _signed_receipt(b, network)
    if a["from"] != b["from"] or a["counter"] != b["counter"]:
        raise BadProof("the two receipts are not the same number of the same account")
    if ta == tb:
        raise BadProof("the two receipts have the same content: that is one receipt, not a double spend")
    if "from" in p and p["from"] != a["from"] or "counter" in p and p["counter"] != a["counter"]:
        raise BadProof("proof header does not match its receipts")
    return a["from"], a["counter"]


def proof_id(p: dict) -> str:
    return f"{p['a']['from']}:{p['a']['counter']}"
