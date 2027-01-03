"""The BYTE test network (test coins only, no real values): one fixed Genesis block.

The whole initial supply sits on the account of the "Genesis" profile (names.GENESIS_ACCOUNT); every other account
starts with 0 and gets coins by receipt. The signed block is public and lives next to this file (testnet_genesis.json),
so every node starts with the same network ID. The network version also goes into the link key: nodes of an older
test network (other version) cannot even finish the handshake, so the two networks never mix.

  python -m mesh.testnet new     create a NEW block (new network ID, new file); only for a deliberate reset
"""
import json
import os
import sys

from . import names
from .balance import Rejected, check_genesis, create_genesis
from .crypto import sha
from .units import GENESIS_SUPPLY, GENESIS_SUPPLY_BYTE

VERSION = 3                                   # 1 = first test network (3 x 10 million on device accounts), 2 = 30 million BYTE
NAME = "BYTE-testnet-3 2026-12-14"
# owner 14.12.2026 (task 9914, variant B): 10 yottabyte = 10^25 BYTE, in units of 0.01 BYTE = 10^27 (mesh/units.py).
# «Make enough, so that there will still be enough in ten years.» The whole supply sits on the Genesis account.
SUPPLY = GENESIS_SUPPLY                       # units
SUPPLY_BYTE = GENESIS_SUPPLY_BYTE             # 10_000_000_000_000_000_000_000_000 BYTE
GENESIS_ACCOUNT = names.GENESIS_ACCOUNT
FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testnet_genesis.json")


def make(name: str = NAME, supply: int = SUPPLY) -> dict:
    return create_genesis(name, [[GENESIS_ACCOUNT, supply]])


def load() -> dict | None:
    """The bundled block (checked), or None if there is none."""
    if not os.path.exists(FILE):
        return None
    with open(FILE, encoding="utf-8") as f:
        g = json.load(f)
    check_genesis(g)
    if [q["to"] for q in g["allocation"]] != [GENESIS_ACCOUNT]:
        raise Rejected("recipient", "Genesis: the whole supply must go to the Genesis account")
    return g


def link_key(join_key: bytes) -> bytes:
    """Join key bound to the network version (older networks do not get past the handshake)."""
    return sha(b"BYTE-join", join_key, str(VERSION).encode())


if __name__ == "__main__":
    if sys.argv[1:] == ["new"]:
        g = make()
        with open(FILE, "w", encoding="utf-8") as f:
            json.dump(g, f, indent=1)
        print("new network", g["network"], "supply", SUPPLY, "units =", SUPPLY_BYTE, "BYTE")
    else:
        print(__doc__)
