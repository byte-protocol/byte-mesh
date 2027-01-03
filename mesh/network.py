"""Which BYTE network a node is on: the MAIN network (default) or, only as an explicit developer option, a test network.

owner 15.12.2026 23:27 (task 06ed): «Away from the name test network, towards mainnet, so that we have no problems
later.» Every node starts on the main network; the old test network 3 (mesh/testnet.py, everything on the Genesis account)
is reachable only with `"network": "testnet"` in the node config or BYTE_NETWORK=testnet, for development.

- MAIN GENESIS = mainnet_genesis.json next to this file: a fair block (mesh/fairnet.py) that allocates nothing: the
  circulation starts at 0 and every BYTE is minted by the round reward (mesh/rounds.py, mesh/reward.py) up to the cap of the network's rule (1.585 ZB since 0.125, 21 YB in old networks;
  task 85c1, «wie Bitcoin»); no special account. Every device starts at 0 and earns from the round reward. The file of today is the dress rehearsal («Generalprobe»); on the real
  start day a new block is cut with `python -m mesh.fairnet new "HEADLINE" --out mesh/mainnet_genesis.json`: a new
  network id, and every node moves the rehearsal data aside by itself (below).
- LINKS stay possible between networks (the link key is the join key of the test network version 3, as before): a node
  of the old network must still get the new version over BYTE (update path), and on the real start day every node of
  the rehearsal block must too. What never mixes is the DATA: receipts carry their network id (balance._check_format),
  and a node takes ledger, names, stake, votes, certificates and beacon messages only from a neighbour whose offer
  names the same network (node.NET_BOUND, `network` in the offer). Chat, calls and updates go across.
- SEPARATION: data_dir/network.json names the network the files in data_dir belong to. A node that finds files of another
  network (or of a node before 0.64, which knew no marker) moves every network-bound file into
  data_dir/networks/<network name>-<time>/ before it opens the ledger: nothing is deleted, the old network can be read
  again by moving the files back. Keys, contacts, chats, pages and settings stay: they belong to the device, not to a
  network. A TPM purse binding names its network (mesh/tpmchip.load_bindings) and so does not carry over either.
"""
import json
import os
import shutil
import time

from . import fairnet, testnet
from .crypto import sha

MAIN = "mainnet"
TEST = "testnet"
KINDS = (MAIN, TEST)
MAIN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mainnet_genesis.json")
# The public link key (task 0df5): every build that has no `.secret.json` of its own links with this key, so strangers who
# build from source or install the released builds join the same network as everybody else. It is derived from a fixed
# sentence, is not a secret and protects nothing: the network is open by design. A private test network sets its own
# `join_key` in the node config.
PUBLIC_JOIN_KEY = "05474513a2548da0a7f4891f121e0d7e391bd735d21334e5d3b5371655669bbe"
MARKER = "network.json"
KEEP_DIR = "networks"
# files of one network: the ledger (snapshot + journals), the names, the payment history, the round beacon and the TPM
# purse bindings taken by gossip (mesh/tpmchip.STORE). Everything
# else in data_dir (keys, contacts, chat, shares, settings) belongs to the device.
BOUND = ("ledger.json", "names.json", "payments.json", "counters.json", "rounds.json", "rounds_certs.jsonl",
         "explorer_seen.json", "genesis.json", "tpm_bindings.json", "events.jsonl", "earn_days.json")   # events.jsonl = the History / Explorer past, earn_days.json = the earnings per day: both are the network's, not the device's (task 0df5: old History survived every network switch)
BOUND_PREFIX = (("ledger-", ".journal"), ("ledger.json.", ""))


def kind(cfg: dict) -> str:
    """mainnet unless the config (or BYTE_NETWORK) asks for the test network explicitly."""
    k = (cfg or {}).get("network") or os.environ.get("BYTE_NETWORK") or MAIN
    return k if k in KINDS else MAIN


def load_main(path: str = MAIN_FILE) -> dict | None:
    """The bundled main-network block, checked by the fair rules (fairnet.check); None if the file is missing."""
    # BYTE_BUNDLED_GENESIS (tests only, task fed9): the test suite pins the block its older modules were written against
    # (two decimals, generalprobe 7) while the bundled block of the app counts in eight decimals; never set on a device
    path = os.environ.get("BYTE_BUNDLED_GENESIS") or path
    if not os.path.exists(path):
        return None
    g = fairnet.load(path)
    if g.get("dev"):
        raise ValueError("The bundled main network must not be a developer block")
    return g


def bundled(k: str) -> dict | None:
    return testnet.load() if k == TEST else load_main()


def label(g: dict | None) -> str:
    """What the app shows: «BYTE mainnet» for a fair block, «BYTE testnet …» for the developer network."""
    if not g:
        return ""
    if g.get("kind") == "fair":
        return "BYTE mainnet" + (" (developer)" if g.get("dev") else "")
    return g.get("name", "")


def is_main(g: dict | None) -> bool:
    return bool(g) and g.get("kind") == "fair" and not g.get("dev")


def link_key(join_key: bytes, network: str | None = None) -> bytes:
    """The link key: the same for every network (update path across a new genesis, see the module text). `network` is
    accepted for the callers and NOT used; separation is by the network id of the data (node.NET_BOUND)."""
    return testnet.link_key(join_key)


def _bound_files(data_dir: str) -> list:
    out = []
    for f in sorted(os.listdir(data_dir)):
        if f in BOUND or any(f.startswith(a) and f.endswith(b) for a, b in BOUND_PREFIX):
            out.append(f)
    return out


def marker(data_dir: str) -> dict:
    try:
        with open(os.path.join(data_dir, MARKER), encoding="utf-8") as f:
            m = json.load(f)
        return m if isinstance(m, dict) else {}
    except (OSError, ValueError):
        return {}


def separate(data_dir: str, g: dict, explicit_genesis: bool = False, move: bool = True) -> str | None:
    """Make data_dir belong to network g. Files of another network move to data_dir/networks/<name>-<time>/ (never
    deleted). explicit_genesis: data_dir/genesis.json is the block of g itself (a lab or developer network) and stays.
    move=False: only the marker (a running node that takes a new block over /api/genesis keeps its old ledger as *.old).
    Returns the folder the old files went to, or None."""
    os.makedirs(data_dir, exist_ok=True)
    m = marker(data_dir)
    if m.get("network") == g["network"]:
        return None
    files = [f for f in _bound_files(data_dir) if not (explicit_genesis and f == "genesis.json")] if move else []
    moved = None
    if files and not (not m and explicit_genesis):   # a lab node that set its own genesis before 0.64: its files are of g
        old = m.get("name") or "before-0.64"
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in old)[:40].strip("_") or "old"
        moved = os.path.join(data_dir, KEEP_DIR, f"{safe}-{time.strftime('%Y%m%d-%H%M%S')}")
        os.makedirs(moved, exist_ok=True)
        if m:
            with open(os.path.join(moved, MARKER), "w", encoding="utf-8") as f:
                json.dump(m, f)
        for f in files:
            shutil.move(os.path.join(data_dir, f), os.path.join(moved, f))
    with open(os.path.join(data_dir, MARKER), "w", encoding="utf-8") as f:
        json.dump({"network": g["network"], "name": g.get("name", ""), "kind": "main" if is_main(g) else "dev",
                   "since": int(time.time())}, f)
    return moved
