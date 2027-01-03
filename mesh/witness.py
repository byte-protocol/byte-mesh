"""Witnesses: what «online» means for the ledger (owner 14.12.2026 10:43, after byte/docs/SECURITY_REVIEW.md F1 and
the analysis of 14.12.: «online» was a TCP connect to 1.1.1.1:443, a ping; a node surrounded by one attacker's devices,
or alone on a hotspot with internet, counted as online and credited receipts nobody else had seen).

Now a node is ONLINE for the ledger only when it has heard FRESH, SIGNED LIST HEADS from at least K distinct nodes
(default K = 3, `cfg["witnesses"]`, never below 2). A list head is the neighbour's statement «my list of redeemed receipts
has n entries and this digest, at this time», signed with its node key, and it only counts when the signature matches
the node the link was authenticated with. Fresh = younger than FRESH_S. Same idea as a light client that wants block
headers from several peers before it believes anything. The ping stays, but only as `internet` for display.

Countersignatures (vouches): after a receipt without a chip was accepted, the node asks its neighbours «do you hold the
same version of receipt X (id, fingerprint)?». A neighbour answers for every item signed: `same` (a countersignature
«I hold this very version», kept with the receipt), `unknown`, or `conflict` together with ITS version, which is a
fraud proof for the asker (mesh/fraud.py). The countersignatures are a record for the holder (how many independent nodes
confirmed a receipt before the money was spent on), not a consensus: they do not change what the ledger accepts.

Forcing: `Node.online = True` (tests, lab scripts, mesh/webgate.py) forces the ledger's online notion as before; a real node
never sets it, it only reads the ping into `internet_up`.

Network attachments (F18, fixed 15.12.2026, task 096e): a node id is cheap, so witnesses count per NETWORK ATTACHMENT,
the same rule the relays follow (node._net_tag: same public address, the same /24 seen from here, the same device).
Three devices of one attacker on one hotspot are ONE witness. Links without an address (Bluetooth, sound, a call) carry
no tag and count per node, like for the relays. Own devices count each on its own (they are the holder's own, never the
attacker's).

Honest limits (also in byte/docs/AUDIT-SCOPE.md): K attachments are still not K people (an attacker with K internet
connections, or K Bluetooth devices next to the victim). This is a stronger online notion than a ping, not a proof of
the whole network's view; once anybody holds a stake, certificates of the confirmers decide (mesh/notary.py).
"""
import threading
import time

from .crypto import canonical, verify

K_DEFAULT = 3
K_MIN = 2
FRESH_S = 90          # a head older than this does not count (heads go out every 20 s with the online tick)
HEADS_MAX = 256       # distinct witnesses kept
ITEMS_MAX = 256       # receipts in one vouch request / answer

_HEX64_LEN = 64
FP_LEN = 64           # fingerprints in heads and vouches are the full receipt commitment (balance.commitment, sha256 hex)


def _is_hex(s, n) -> bool:
    if not isinstance(s, str) or len(s) != n:
        return False
    try:
        bytes.fromhex(s)
        return True
    except ValueError:
        return False


# --- list heads ---

def head_text(h: dict) -> bytes:
    return b"BYTE-head|" + canonical({k: h[k] for k in ("network", "node", "n", "digest", "t")})


def make_head(signing_key, network: str, ledger, t=None) -> dict:
    """My signed list head: how many receipts I hold and a digest over their ids and fingerprints."""
    h = {"network": network, "node": signing_key.id, "n": len(ledger.redeemed), "digest": ledger.digest(),
         "t": int(t if t is not None else time.time())}
    h["sig"] = signing_key.sign(head_text(h))
    return h


def check_head(h, network: str, node_id: str) -> bool:
    """A well-formed head of this network, signed by exactly the node the link belongs to."""
    if not isinstance(h, dict) or h.get("network") != network or h.get("node") != node_id:
        return False
    if not (_is_hex(h.get("node"), 64) and type(h.get("n")) is int and h["n"] >= 0 and type(h.get("t")) is int
            and _is_hex(h.get("digest"), FP_LEN) and _is_hex(h.get("sig"), 128)):
        return False
    try:
        return verify(h["node"], head_text(h), h["sig"])
    except (TypeError, ValueError):
        return False


class Witnesses:
    """Fresh signed list heads per neighbour; `online()` is the ledger's online notion."""

    def __init__(self, network: str, k=K_DEFAULT, fresh_s=FRESH_S):
        self.network = network
        self.k = max(K_MIN, int(k or K_DEFAULT))
        self.fresh_s = fresh_s
        self.heads = {}        # node id -> {head, at, tag}
        self.lock = threading.Lock()

    def take(self, h, node_id: str, now=None, tag=None) -> bool:
        """A head from the link of `node_id`. False if it is malformed, of another network or not signed by that node.
        `tag` = the network attachment of that link (node._net_tag) or None (no address, or an own device)."""
        if not check_head(h, self.network, node_id):
            return False
        now = now if now is not None else time.time()
        with self.lock:
            old = self.heads.get(node_id)
            if old is not None and old["head"]["t"] > h["t"]:
                return False      # an older head replayed
            if old is None and len(self.heads) >= HEADS_MAX:
                stale = min(self.heads.items(), key=lambda kv: kv[1]["at"])
                del self.heads[stale[0]]
            self.heads[node_id] = {"head": h, "at": now, "tag": tag}
        return True

    def forget(self, node_id: str):
        with self.lock:
            self.heads.pop(node_id, None)

    def fresh(self, now=None) -> list:
        """Node ids with a fresh head."""
        now = now if now is not None else time.time()
        with self.lock:
            return [i for i, v in self.heads.items() if now - v["at"] <= self.fresh_s]

    def count(self, now=None) -> int:
        """Distinct witnesses: fresh heads, one per network attachment (untagged links count per node)."""
        now = now if now is not None else time.time()
        with self.lock:
            return len({v["tag"] or "id:" + i for i, v in self.heads.items() if now - v["at"] <= self.fresh_s})

    def online(self, now=None) -> bool:
        return self.count(now) >= self.k

    def state(self, now=None) -> dict:
        n = self.count(now)
        return {"n": n, "nodes": len(self.fresh(now)), "k": self.k, "online": n >= self.k, "fresh_s": self.fresh_s}


# --- countersignatures (vouches) ---

def vouch_text(network: str, rid: str, fp: str, s: str) -> bytes:
    return b"BYTE-vouch|" + canonical({"network": network, "id": rid, "fp": fp, "s": s})


def sign_answers(signing_key, network: str, answers: list) -> list:
    """Signs every answer of balance.Ledger.answer_vouch with the node key: `same` becomes a countersignature anyone
    can check later («node N held this very version»)."""
    out = []
    for a in answers[:ITEMS_MAX]:
        a = dict(a)
        a["sig"] = signing_key.sign(vouch_text(network, a["id"], a["fp"], a["s"]))
        out.append(a)
    return out


def check_answer(a, network: str, node_id: str) -> bool:
    """One answer, signed by the node of the link it came over."""
    if not isinstance(a, dict) or a.get("s") not in ("same", "unknown", "conflict"):
        return False
    if not (isinstance(a.get("id"), str) and len(a["id"]) <= 80 and _is_hex(a.get("fp"), FP_LEN) and _is_hex(a.get("sig"), 128)):
        return False
    try:
        return verify(node_id, vouch_text(network, a["id"], a["fp"], a["s"]), a["sig"])
    except (TypeError, ValueError):
        return False
