"""Hub relay: the device in the middle of a shared medium relays and earns (owner 12.12.2026 07:12/07:13).

Two BYTE devices on the hotspot of a third one: every packet physically runs through the hotspot device. With its relay
switch for the way «hotspot» on, BYTE makes that visible and paid: the fellow clients do not link directly with each other,
their data goes as a normal onion through the hotspot device (one relay), which counts it in its relay book and earns
its wage (percent, 100 = 1:1) or nothing when free (mesh/pricing.py). Switch off = the hotspot stays plain Wi-Fi: the clients link
directly, free, nothing is counted.

The ways with one device in the middle by themselves (Bluetooth, sound, phone call, USB: one link per pair) need nothing
here, the device in the middle is a relay already (node._relay, relay_ways). Only a shared medium lets the clients talk
past the device that carries them, the Wi-Fi hotspot is that medium (docs/HUB.md).

- Host side: a link is a hotspot client when its local address is the access point of a hotspot range
  (relayways.HOTSPOT_NETS, x.x.x.1) and the other end lies in the same /24, or the node hosts its own BYTE hotspot and the
  link runs over it. While hub_on() (relay not paused, relay_ways allow «hotspot»), the host sends every client the message
  {"type": "hub", "on": true, "members": [ids]}: its hotspot clients except its own devices (own devices of the host reach
  everybody directly: no paying oneself, no inflated earnings).
- Client side: a direct link to a fellow member of the same hub (both in its list, the hub link open) is closed and not
  taken again while the hub is on; the routes then run over the hub. Off or hub gone: direct links come back.
- No double counting: the data is counted once, by the hub, in node._relay, the same place as every other relay.
- Fair share per link (mesh/fairshare.py) holds as before: every client is one direct neighbour of the hub.
- Limit: a changed app can still link directly past the hub (the access point forwards anyway); then the hub just earns
  nothing for that pair, nobody pays twice.
"""
import threading
import time

from . import relayways

TICK_S = 3


def _addr(sock, peer=False):
    try:
        return (sock.getpeername() if peer else sock.getsockname())[0]
    except (OSError, AttributeError, IndexError, TypeError):
        return ""


def ap_link(l, hosting=False, link_ways=None):
    """Is this link a client of my own hotspot? (my address is the access point x.x.x.1 of a hotspot range and the other
    end lies in the same /24, or I host a BYTE hotspot and the link runs over it)."""
    if getattr(l, "kind", "") != "wifi":
        return False
    me, other = _addr(getattr(l, "sock", None)), _addr(getattr(l, "sock", None), peer=True)
    if me.startswith(relayways.HOTSPOT_NETS) and me.endswith(".1") and other != me and other.rsplit(".", 1)[0] == me.rsplit(".", 1)[0]:
        return True
    return bool(hosting and link_ways is not None and "hotspot" in link_ways)


def is_access_point(hub_link) -> bool:
    """Is the other end of my link to the claimed hub the access point of my Wi-Fi (x.x.x.1 of my own /24)? Security
    audit 6373 (26.12.2026): any neighbour in the same /24 could declare itself the hub and every node closed its direct
    links to the others; a hub is only ever the device that carries the Wi-Fi. Unknown addresses (tests): as before."""
    me, other = _addr(getattr(hub_link, "sock", None)), _addr(getattr(hub_link, "sock", None), peer=True)
    if not me or not other or "." not in me or "." not in other:
        return True
    return other.endswith(".1") and other.rsplit(".", 1)[0] == me.rsplit(".", 1)[0]


def through_hub(l, hub_link):
    """Does link `l` run over the same Wi-Fi as my link to the hub (my end in the same /24 as my end toward the hub)?"""
    if getattr(l, "kind", "") != "wifi":
        return False
    me, hub_me = _addr(getattr(l, "sock", None)), _addr(getattr(hub_link, "sock", None))
    if not me or not hub_me or "." not in me or "." not in hub_me:
        return True   # unknown addresses (tests, odd sockets): as before, the hub decides
    return me.rsplit(".", 1)[0] == hub_me.rsplit(".", 1)[0]


class Hub:
    def __init__(self, node):
        self.node = node
        self.lock = threading.Lock()
        self.sent = {}       # client link id -> (link, members list last sent) (host side)
        self.hubs = {}       # hub id -> {"members": set, "t": time} (client side)
        self.refused = {}    # peer id -> time of the last refused direct link (one event per minute)

    # ---------- host side ----------
    def on(self):
        """Do I relay for my hotspot clients? Relay switch on and the way «hotspot» among the relay ways."""
        c = self.node.cfg
        return not c.get("pause_relay") and relayways.allows(c.get("relay_ways"), {"hotspot"})

    def is_member_link(self, l):
        h = getattr(self.node, "hotspot", None)
        hosting = bool(h is not None and getattr(h, "is_hosting", False))
        return ap_link(l, hosting, self.node._link_ways(l) if hosting else None)

    def members(self):
        """My hotspot clients that are not my own devices (ids), only while the hub is on."""
        if not self.on():
            return []
        try:
            own = set(self.node.own.members())
        except Exception:   # noqa: BLE001
            own = set()
        return sorted(l.id for l in list(self.node.links.values()) if l.open and l.id not in own and self.is_member_link(l))

    def tick(self):
        """Host: tell every hotspot client the current list when it changed (and once after a new link, also when the
        same peer reconnects before the old link was forgotten: Phone A Phone F 12.12., the client never heard of the hub)."""
        mem = self.members()
        ids = set(mem)
        for l in list(self.node.links.values()):
            if not l.open:
                continue
            want = mem if l.id in ids else None
            if l.id not in ids and l.id not in self.sent:
                continue
            last = self.sent.get(l.id)
            if last and last[0] is l and last[1] == want:   # a new link to the same peer (reconnect) gets the list again
                continue
            try:
                l.send({"type": "hub", "on": want is not None, "members": want or []})
                self.sent[l.id] = (l, want)
            except OSError:
                pass
        for k in [k for k in self.sent if k not in self.node.links]:
            del self.sent[k]

    # ---------- client side ----------
    def on_message(self, l, header):
        members = header.get("members") if header.get("on") else []
        members = {str(x) for x in (members or [])[:256]}
        with self.lock:
            if members:
                self.hubs[l.id] = {"members": members, "t": time.time(), "name": l.peer.get("name", "")}
            else:
                self.hubs.pop(l.id, None)
        if members:
            self.enforce()

    def blocks(self, peer_id, link=None):
        """Must a direct link to this peer give way to the hub? Both of us are members of an open hub that is not the peer,
        and the link runs over the hub's own Wi-Fi (`link` given). A cable, Bluetooth or another Wi-Fi never passes the hub
        device: such a link stays (15.12.2026 20:29, task cab7: the PC dropped its USB cable link to the Phone C the moment the
        Phone C also joined the Phone A hotspot, and the pair went cable, Bluetooth, Wi-Fi, gone, again and again)."""
        me = self.node.signing_key.id
        with self.lock:
            hubs = list(self.hubs.items())
        for hid, e in hubs:
            hl = self.node.links.get(hid)
            if hl is None or not hl.open or not is_access_point(hl):
                continue
            if peer_id != hid and me in e["members"] and peer_id in e["members"]:
                if link is not None and not through_hub(link, hl):
                    continue
                return hid
        return None

    def enforce(self):
        """Close direct links to fellow members (their data goes through the hub from now on)."""
        for l in list(self.node.links.values()):
            hid = self.blocks(l.id, l) if l.open else None
            if hid:
                self.refuse(l, hid)

    def refuse(self, l, hid):
        now = time.time()
        if now - self.refused.get(l.id, 0) > 60:
            self.node.event("hub", f"{l.peer.get('name', '')}: over the hotspot of {self.node.name_of(hid)} "
                            f"(it relays and earns), no direct link")
        self.refused[l.id] = now
        l.close()

    def forget_gone(self):
        with self.lock:
            for k in [k for k in self.hubs if k not in self.node.links or not self.node.links[k].open]:
                del self.hubs[k]

    def state(self):
        """/api/status relay.hub: am I a hub (clients) and over which hubs do I run."""
        with self.lock:
            via = [{"id": k, "name": e["name"], "members": len(e["members"])} for k, e in self.hubs.items()]
        return {"on": self.on(), "clients": len(self.members()), "via": via}

    def run(self):
        while self.node.running:
            try:
                self.forget_gone()
                self.tick()
            except Exception as e:   # noqa: BLE001
                self.node.event("error", f"hub: {e}")
            time.sleep(TICK_S)
