"""Anonymous device names (owner 12.12.2026 07:53): never the Windows computer name (DESKTOP-xxxx), a phone model, a MAC
or a real Wi-Fi name goes to other devices. Default = «BYTE-» + a short word and two characters from the node key, the
owner may pick a nickname. The node checks its name at every start (node.__init__) and replaces a system name.
"""
import platform
import re
import socket

WORDS = ("Fern", "Moss", "Reed", "Oak", "Pine", "Ash", "Elm", "Ivy", "Sage", "Rye", "Kelp", "Lark", "Wren", "Finch", "Otter",
         "Lynx", "Hare", "Fox", "Owl", "Crow", "Pike", "Carp", "Bee", "Moth", "Dune", "Reef", "Cove", "Peak", "Vale", "Brook",
         "Glen", "Mesa", "Delta", "Fjord", "Cliff", "Stone", "Flint", "Quartz", "Amber", "Coral", "Pearl", "Jade", "Opal",
         "Ruby", "Onyx", "Mint", "Basil", "Thyme", "Clove", "Plum", "Fig", "Kiwi", "Lime", "Pear", "Cedar", "Birch", "Maple",
         "Willow", "Aspen", "Alder", "Holly", "Heath", "Bloom", "Comet")
SYSTEM = re.compile(r"^(DESKTOP|LAPTOP|WIN-|MININT|IPHONE|IPAD|GALAXY|SM-|REDMI|M\d{4}|HUAWEI|VOG-|ELE-|MAR-|PIXEL|ONEPLUS|XIAOMI|MOTO)[-_ ]?",
                    re.IGNORECASE)
MAC = re.compile(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", re.IGNORECASE)


def anon(node_id: str) -> str:
    """BYTE-<word><2 hex>, stable per node key, says nothing about the device."""
    h = (node_id or "0000").lower()
    return f"BYTE-{WORDS[int(h[:4], 16) % len(WORDS)]}{h[4:6].upper()}"


def _system_names() -> set:
    out = set()
    for f in (socket.gethostname, platform.node):
        try:
            n = (f() or "").strip().lower()
        except OSError:
            n = ""
        if n:
            out.add(n)
            out.add(n.split(".")[0])
    return out


def is_system(name) -> bool:
    """Does the name give the device away (computer name, model, MAC)? Empty counts too."""
    n = str(name or "").strip()
    return not n or n.lower() in _system_names() or bool(SYSTEM.match(n)) or bool(MAC.search(n))


def clean(name, node_id: str) -> str:
    """The name the node may send: the owner's nickname, else the anonymous default."""
    return anon(node_id) if is_system(name) else str(name).strip()[:40]
