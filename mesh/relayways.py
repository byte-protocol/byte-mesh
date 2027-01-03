"""Relay ways: over which ways this node relays for others, separate from the ways it uses to connect itself.

Example: the phone is connected over Bluetooth and relays for the devices that joined its hotspot.
- cfg "relay_ways": list of way ids (the tile ids of the app: wifi, lan, hotspot, bluetooth, sound, usb, radio, internet,
  mobile, call), or None/absent = every way (the behaviour before 0.6). An empty list relays over no way at all.
- A relay request is taken only when the link it came in on belongs to one of these ways (node._relay); the offer carries
  "relay_kinds", so senders never plan a route that enters this node over another way (route_selection.routes).
- RelayBook counts per neighbour what was relayed for it and what that earned (relay price minus the price paid onward),
  shown in /api/status "relay" (the Relay part of the Connect page). docs/RELAY-WAYS.md
"""
import threading
import time

from . import nearby

# Factory setting of relaying (owner 12.12. 08:31): OFF on every device until the owner switches it on (in the app: a
# connection under «Share your connection», with its price in BYTE chosen in the same step). A config without
# "pause_relay" counts as not DEFAULT_ON (node.Node); the welcome page reads it too (mesh/welcome.py).
DEFAULT_ON = False

WAYS = ("wifi", "lan", "hotspot", "bluetooth", "sound", "call", "usb", "radio", "internet", "mobile")
# Link kind in the mesh -> the ways of the app that belong to it (Wi-Fi and cable share the kind "wifi")
KIND_WAYS = {"wifi": ("wifi", "lan", "hotspot"), "bluetooth": ("bluetooth",), "nearby": ("sound",), "radio": ("usb", "radio"),
             "internet": ("internet", "mobile"), "cellular": ("mobile",), "cable": ("lan",), "call": ("call",), "sms": ()}   # call: the way «Phone call» (mesh/phone/way.py)
# Address ranges of BYTE hotspots: Windows hosted network, NetworkManager hotspot, hostapd on Ambio OS, ESP32 BYTE-Mesh,
# Android hotspot / local-only hotspot
HOTSPOT_NETS = ("192.168.137.", "10.42.0.", "192.168.72.", "192.168.71.", "192.168.43.", "192.168.49.")


def clean(ways):
    """Setting from the app: None = every way, else the known way ids in a fixed order."""
    if ways is None:
        return None
    return [w for w in WAYS if w in set(str(x) for x in ways)]


def kinds(ways):
    """Link kinds that belong to the chosen ways (for the offer); None = every kind."""
    if ways is None:
        return None
    return sorted({k for k, ws in KIND_WAYS.items() if any(w in ways for w in ws)})


def link_ways(l, hotspot_on=False):
    """The ways of one open link: a Wi-Fi link is "wifi" or "lan" by its interface, plus "hotspot" when it runs over a
    BYTE hotspot (own hotspot address range, or this device joined/hosts one)."""
    kind = getattr(l, "kind", "")
    if kind != "wifi":
        return set(KIND_WAYS.get(kind, (kind,)))
    w = getattr(l, "way", None)
    if w is None:
        w = nearby.way_of_sock(getattr(l, "sock", None))
    out = {w or "wifi"}
    try:
        ip = l.sock.getsockname()[0]
    except (OSError, AttributeError, IndexError, TypeError):
        ip = ""
    if hotspot_on or ip.startswith(HOTSPOT_NETS):
        out.add("hotspot")
    return out


def allows(relay_ways, ways):
    """May a relay request that came in over these ways be taken? None = every way."""
    return relay_ways is None or bool(set(relay_ways) & set(ways))


class RelayBook:
    """Per neighbour: bytes and requests relayed for it, credit earned (relay price minus what was paid onward), last time."""

    def __init__(self):
        self.lock = threading.Lock()
        self.by = {}

    def note(self, peer_id, name, ways, nbytes, earned):
        with self.lock:
            e = self.by.setdefault(peer_id, {"id": peer_id, "name": name, "bytes": 0, "requests": 0, "earned": 0, "t": 0, "ways": []})
            e.update(name=name or e["name"], t=time.time(), ways=sorted(ways))
            e["bytes"] += int(nbytes)
            e["requests"] += 1
            e["earned"] += max(0, int(earned))

    def state(self, open_ids=(), fresh=600):
        """Neighbours relayed for in the last `fresh` seconds (newest first), with "active" = link still open, and the sum."""
        now = time.time()
        with self.lock:
            rows = [dict(e, ago=round(now - e["t"]), active=e["id"] in open_ids) for e in self.by.values() if now - e["t"] <= fresh]
            total = sum(e["earned"] for e in self.by.values())
            nbytes = sum(e["bytes"] for e in self.by.values())
        rows.sort(key=lambda e: e["ago"])
        return {"for": rows, "earned": total, "bytes": nbytes}
