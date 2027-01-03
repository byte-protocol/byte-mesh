"""Meeting point for the internet way between own devices (mesh/p2p.py, docs/INTERNET-P2P.md).

Behind a mobile or home NAT a device cannot know the address it has outside. The meeting point tells it ("you came from
198.51.100.4:5678") and introduces the devices of the same owner to each other, so they can punch through their NATs at the
same moment. It never carries data: no relay, no gateway, no tunnel, no web page, no list of anything.

- Standard library only, one UDP port; packets MAGIC "BYTM" + "R" + JSON {tag, id, t, name, mac}.
- Groups by `tag` (derived from the group secret of the own devices, unguessable). With --tags only these tags get an
  answer; every other packet is dropped silently, so a scan of the port sees nothing.
- Keeps an entry 90 s (devices register every 20 s), forgets everything when it stops; --minutes ends it by itself.
- Since 15.12.2026 (task d4bd) the same class runs inside every BYTE node on its internet socket (mesh/p2p.py): any node
  with a reachable connection is a meeting point, free of charge, no server of ours. Limits keep it small: at most
  MAX_GROUPS groups, MAX_PER_GROUP devices per group, RATE_PER_S registrations per sender address.

Run stand-alone (own infrastructure, tests): python -m mesh.meet --port 47001 --tags tags.txt --minutes 60
"""
import argparse
import json
import socket
import time

MAGIC = b"BYTM"
KEEP_S = 90
MAX_GROUPS = 512
MAX_PER_GROUP = 16
RATE_PER_S = 5


def ep_text(addr):
    h, p = addr[0], addr[1]
    if h.startswith("::ffff:"):
        h = h[7:]
    return f"[{h}]:{p}" if ":" in h else f"{h}:{p}"


class Meet:
    def __init__(self, tags=None):
        self.tags = set(tags) if tags else None
        self.reg = {}          # tag -> {device id: {"addr", "t", "mac", "name", "seen"}}
        self.stats = {"in": 0, "dropped": 0, "answers": 0}
        self.rate = {}         # sender ip -> [window start, count]

    def _flood(self, src, now):
        r = self.rate.get(src[0])
        if not r or now - r[0] >= 1.0:
            if len(self.rate) > 4096:
                self.rate.clear()
            self.rate[src[0]] = [now, 1]
            return False
        r[1] += 1
        return r[1] > RATE_PER_S

    def handle(self, data, src, me=None):
        """Returns [(bytes, addr)] to send. `me`: the id of the node this meeting point runs in (mesh/p2p.py), sent along
        so a device can also open a BYTE link to it and use it as a relay when punching fails."""
        self.stats["in"] += 1
        if data[:5] != MAGIC + b"R" or len(data) > 1200:
            self.stats["dropped"] += 1
            return []
        try:
            d = json.loads(data[5:].decode())
            tag, pid, t, mac = str(d["tag"]), str(d["id"]), int(d["t"]), str(d["mac"])
        except (ValueError, KeyError, TypeError, UnicodeDecodeError, OverflowError):   # OverflowError: int(inf) (fuzzing 29.12.2026)
            self.stats["dropped"] += 1
            return []
        if len(tag) != 32 or len(pid) != 64 or (self.tags is not None and tag not in self.tags):
            self.stats["dropped"] += 1
            return []
        now = time.time()
        if self._flood(src, now):
            self.stats["dropped"] += 1
            return []
        if tag not in self.reg and len(self.reg) >= MAX_GROUPS:
            for t in [t for t, g in self.reg.items() if all(now - v["seen"] > KEEP_S for v in g.values())]:
                del self.reg[t]
            if len(self.reg) >= MAX_GROUPS:
                self.stats["dropped"] += 1
                return []
        g = self.reg.setdefault(tag, {})
        for k in [k for k, v in g.items() if now - v["seen"] > KEEP_S]:
            del g[k]
        if pid not in g and len(g) >= MAX_PER_GROUP:
            self.stats["dropped"] += 1
            return []
        known = g.get(pid)
        moved = not known or known["addr"] != src
        g[pid] = {"addr": src, "t": t, "mac": mac, "name": str(d.get("name", ""))[:32], "seen": now}
        out = []

        def entry(i, v):
            return {"id": i, "addr": ep_text(v["addr"]), "t": v["t"], "mac": v["mac"], "name": v["name"]}
        others = [entry(i, v) for i, v in g.items() if i != pid]
        ans = {"you": ep_text(src), "peers": others}
        if me:
            ans["node"] = me
        out.append((MAGIC + b"r" + json.dumps(ans).encode(), src))
        if moved:   # tell the others at once: they start their hellos now, so both NATs open at the same moment
            me_e = entry(pid, g[pid])
            for i, v in g.items():
                if i != pid:
                    intro = {"you": ep_text(v["addr"]), "peers": [me_e]}
                    if me:
                        intro["node"] = me
                    out.append((MAGIC + b"r" + json.dumps(intro).encode(), v["addr"]))
        self.stats["answers"] += len(out)
        return out


def main():
    ap = argparse.ArgumentParser(description="BYTE meeting point (addresses only, own devices only)")
    ap.add_argument("--port", type=int, default=47001)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--tags", help="file with the allowed group tags, one per line (without: every tag)")
    ap.add_argument("--minutes", type=float, default=60, help="ends by itself after this many minutes")
    ap.add_argument("--log", action="store_true", help="print each registration (time, device id prefix, address)")
    a = ap.parse_args()
    tags = None
    if a.tags:
        with open(a.tags, encoding="utf-8") as f:
            tags = [x.strip() for x in f if x.strip()]
    m = Meet(tags)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((a.host, a.port))
    s.settimeout(1.0)
    end = time.time() + a.minutes * 60
    while time.time() < end:
        try:
            data, src = s.recvfrom(2048)
        except socket.timeout:
            continue
        for pkt, to in m.handle(data, src):
            try:
                s.sendto(pkt, to)
            except OSError:
                pass
        if a.log and data[:5] == MAGIC + b"R":
            print(time.strftime("%H:%M:%S"), "register from", ep_text(src), flush=True)
    print("meeting point ended", m.stats, flush=True)


if __name__ == "__main__":
    main()
