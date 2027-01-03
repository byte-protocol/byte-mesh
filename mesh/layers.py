"""The four core layers of BYTE and what sits above them (owner 14.12.2026 20:33: «Zusammenziehen, ja»).

The core is four layers; everything else is a SERVICE above them, replaceable, and may use any layer. A core module
never imports a service: that is the one structural rule, checked by tests/test_layers.py against the real imports of
every module in this package. Picture and reasoning: byte `docs/LAYERS.md`.

    1 keys    identity = account: key pair, keys at rest, three-word address, anonymous device name, own devices
    2 link    encrypted neighbour connection and the ways that carry it (Wi-Fi, hotspot, Bluetooth, cable, internet P2P,
              sound, phone call, SMS, USB stick, ESP32); the free control channel
    3 relay   the paid data channel: onion relaying, ONE price rule (bytes x factor per forwarder, 0 ... any), route choice,
              number of relays (privacy), fair share per link
    4 ledger  the currency: fixed genesis amount, the signed numbered receipt IS the money, coverage, two classes
              (secure / offline payment), fraud proofs, witnesses («online»), the chip as an optional signer, and
              since 21:21 the confirmers with a stake (notary: votes, certificates, checkpoints) that make an online
              payment secure BEFORE acceptance

Services (above the core): ByteSearch, hosting and files, programs, live channels, chat and calls, contacts and profile,
names, explorer, gateway (= relay into the internet), updates and the hotspot welcome page.
`node.py` assembles everything and may import anything; `appauth.py` is its local app interface.

This file does not move code. It names where every module belongs so that the structure is visible and tested; moving
modules into sub-packages is a later, separate step (the live branches of other agents would conflict today).
"""
import ast
import os
import sys
import warnings

PACKAGE = os.path.dirname(os.path.abspath(__file__))

CORE = ("keys", "link", "relay", "ledger")           # bottom to top
ABOVE = ("service", "assembly")

LAYER_TITLES = {
    "keys": "1 Keys: identity = account",
    "link": "2 Link: encrypted neighbour connection + ways",
    "relay": "3 Relay + price: the paid data channel",
    "ledger": "4 Ledger: the currency (BYTE)",
    "service": "Services above the core (replaceable)",
    "assembly": "Assembly: the node and its app interface",
}

# top-level module or package name -> layer
MODULES = {
    # 1 keys
    "crypto": "keys", "keystore": "keys", "words": "keys", "address": "keys", "anonname": "keys", "owndevices": "keys",
    # 2 link (connection + ways)
    "link": "link", "codebook": "link", "codebook_data": "link", "nearby": "link", "hotspot": "link",
    "ble_auto": "link", "ble_chat": "link", "bt_bridge": "link", "bt_rfcomm": "link", "esp32_bridge": "link",
    "p2p": "link", "meet": "link", "tor": "link", "sneakernet": "link", "sms": "link", "phone": "link", "numberplan": "link",
    # 3 relay + price
    "pricing": "relay", "route_selection": "relay", "privacy": "relay", "fairshare": "relay", "relayways": "relay",
    "hub": "relay", "units": "relay",       # the amount unit (units.UNITS_PER_BYTE per BYTE, a rule of the network): the price rule already needs it
    # 4 ledger
    "balance": "ledger", "fraud": "ledger", "witness": "ledger", "tpmchip": "ledger", "tpmproof": "ledger",
    "testnet": "ledger", "fairnet": "ledger", "reward": "ledger", "lottery": "ledger",   # fair genesis + round reward (task 8181)
    "sortition": "ledger",   # drawn confirmer groups per payer, prototype not wired (task 62b3/ada7)
    "notary": "ledger",   # confirmers with a stake: votes, certificates, checkpoints (owner 14.12. 21:21, task 8d98)
    "network": "ledger", "rounds": "ledger",   # main network by default, separation, round reward in the node (task 06ed)
    "places": "ledger",   # one line = one place in the round reward, relays without stake (owner 15.12. 11:53, task d7ce)
    "attest": "ledger",   # Android key attestation: one place per phone in the round reward (owner 16.12. 12:16, task b17c)
    "attest_se": "ledger",   # secure element with a maker's chain (ATECC608 Trust&GO): one place per chip, prototype (task c5a4)
    # services
    "search": "service", "search_pay": "service", "search_select": "service", "finder": "service",
    "rank_guard": "service", "crawler": "service", "popular": "service", "ble_lookup": "service",     # ByteSearch
    "search_service": "service",   # ByteSearch runs as a service in the network (0.55)
    "shares": "service", "filegrant": "service", "profilefields": "service", "visitpay": "service", "seller": "service", "paidvisits": "service",                              # hosting, files
    "transfer": "service",   # pieces with checksum, resume, several sources (docs/TRANSFER.md): used by update + filegrant
    "programs": "service", "livestream": "service", "names": "service", "nameprice": "service", "identity": "service", "idnode": "service", "explorer": "service",
    "contacts": "service", "call": "service",                                                         # chat/calls/profile
    "internet_exit": "service", "whole_device": "service", "webgate": "service",                      # gateway
    "update": "service", "buildinfo": "service", "welcome": "service", "guestweb": "service",                             # distribution
    "versions": "service",   # open updates: versions, rebuilds, own trust list, free copies, rule signals (0.59, task f8fe)
    "offline": "service",    # BYTE files: a message or payment as one portable file (USB stick, sound; task 2b3b W10)
    "earnings": "service",   # where the earnings come from (relay, round reward, gateway, stake) for the app's display (task 909d)
    # assembly
    "node": "assembly", "appauth": "assembly", "mesh": "assembly", "layers": "assembly",
    "apps": "assembly",   # core API v1: a token and its rights per foreign app (docs/CORE-API.md, task a046)
    "single": "assembly",   # one node process per data folder (node.lock, 0.146, task a316)
    "stall": "assembly",    # a node that is alive but stuck heals itself (stall.txt, exit 4; 0.184, task 7f64)
}

# Core module -> service it imports today. Known debts, to be removed one by one (a fix = delete the line here).
KNOWN_DEBTS = {
    ("nearby", "ble_lookup"),    # BLE bridge answers ByteSearch lookups for phones without a node
    ("hotspot", "welcome"),      # the hotspot serves the welcome page (captive portal)
    ("testnet", "names"),        # test genesis seeds the names of the test network
}


def layer_of(name: str):
    return MODULES.get(name.split(".")[0])


# The core's distribution (byte docs/CORE-SPLIT-PLAN.md §3): the four layers plus what byte-core needs to run and to spread
# itself over BYTE without an app: the assembly, and the update modules the plan moves in on purpose (updates travel
# without an app, owner 15.12.2026 18:23). Everything else is a service an app brings along.
CORE_EXTRA = ("update", "versions", "transfer", "buildinfo")


def core_modules() -> list:
    """Modules of byte-core (the headless node + core API): the four layers, the assembly, CORE_EXTRA."""
    return sorted(m for m, l in MODULES.items() if l in CORE or l == "assembly" or m in CORE_EXTRA)


def service_modules() -> list:
    """Modules of the service layer that an app on top brings (the reference app today: byte-services)."""
    return sorted(m for m, l in MODULES.items() if l == "service" and m not in CORE_EXTRA)


def is_core_file(rel_path: str) -> bool:
    """Does a file of mesh/ (path relative to the package, / separated) belong to byte-core?"""
    top = rel_path.replace(os.sep, "/").split("/")[0]
    top = top[:-3] if top.endswith(".py") else top
    if top in ("__init__", "build.json", "start_follow.json", "roots", "words", "cacert.pem", "mainnet_genesis.json", "testnet_genesis.json"):   # package file, build id, start list, trust roots, word list, CA list (internet ways), genesis blocks
        return True
    return top in core_modules()


def modules_on_disk(package=PACKAGE) -> list:
    """Top-level modules and packages of mesh/ (what the mapping must cover)."""
    out = []
    for f in sorted(os.listdir(package)):
        p = os.path.join(package, f)
        if f.endswith(".py") and f != "__init__.py":
            out.append(f[:-3])
        elif os.path.isdir(p) and os.path.isfile(os.path.join(p, "__init__.py")):
            out.append(f)
    return out


def _py_files(package):
    for root, _dirs, files in os.walk(package):
        if "__pycache__" in root:
            continue
        for f in files:
            if f.endswith(".py"):
                yield os.path.join(root, f)


def imports(package=PACKAGE) -> dict:
    """top-level module -> set of top-level mesh modules it imports (from the AST, not by running anything)."""
    deps = {}
    for path in _py_files(package):
        rel = os.path.relpath(path, package).replace(os.sep, "/")
        top = rel.split("/")[0]
        top = top[:-3] if top.endswith(".py") else top
        if top == "__init__":
            top = "mesh"
        in_subpackage = "/" in rel
        with open(path, encoding="utf-8") as f:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")      # a module's own escape-sequence warnings are not ours
                    tree = ast.parse(f.read())
            except SyntaxError:
                continue
        found = deps.setdefault(top, set())
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom):
                if n.level == 1 and not in_subpackage:
                    found.update([n.module.split(".")[0]] if n.module else [a.name for a in n.names])
                elif n.level == 2 and in_subpackage:
                    found.update([n.module.split(".")[0]] if n.module else [a.name for a in n.names])
                elif n.level == 0 and n.module and n.module.split(".")[0] == "mesh":
                    parts = n.module.split(".")
                    found.update([parts[1]] if len(parts) > 1 else [a.name for a in n.names])
            elif isinstance(n, ast.Import):
                for a in n.names:
                    parts = a.name.split(".")
                    if parts[0] == "mesh" and len(parts) > 1:
                        found.add(parts[1])
        found.discard(top)
    return deps


def violations(package=PACKAGE) -> set:
    """(core module, service) pairs: a core module importing something above the core."""
    out = set()
    for mod, found in imports(package).items():
        if layer_of(mod) not in CORE:
            continue
        for d in found:
            if layer_of(d) in ABOVE:
                out.add((mod, d))
    return out


def upward(package=PACKAGE) -> set:
    """(lower core module, higher core module): a core layer importing a core layer above it."""
    rank = {l: i for i, l in enumerate(CORE)}
    out = set()
    for mod, found in imports(package).items():
        lm = layer_of(mod)
        if lm not in CORE:
            continue
        for d in found:
            ld = layer_of(d)
            if ld in CORE and rank[ld] > rank[lm]:
                out.add((mod, d))
    return out


def table() -> str:
    """The mapping as a Markdown table (pasted into byte docs/LAYERS.md)."""
    rows = ["| Layer | Modules (byte-mesh `mesh/`) |", "|---|---|"]
    for layer in CORE + ABOVE:
        mods = sorted(m for m, l in MODULES.items() if l == layer)
        rows.append(f"| {LAYER_TITLES[layer]} | " + ", ".join(f"`{m}`" for m in mods) + " |")
    return "\n".join(rows)


if __name__ == "__main__":
    if "--core" in sys.argv:      # the file list of byte-core (what a core-only package ships)
        print(" ".join(core_modules()))
        raise SystemExit(0)
    print(table())
    print()
    print("core -> service imports (known debts):", sorted(violations()))
    print("core layer importing a higher core layer:", sorted(upward()))
    missing = [m for m in modules_on_disk() if m not in MODULES]
    print("modules without a layer:", missing)
