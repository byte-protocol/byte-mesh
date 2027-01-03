"""Permanent chain test: several random multi-hop chains over different ways, both directions, with timing.

Every chain is a line of 3 to 5 real nodes on 127.0.0.1 (seeded random order and a random way per hop). Nothing is
routed by hand: the links come up by themselves (fixed `connect` of the config, or the surroundings scan with a
platform-reported way: Wi-Fi, LAN, Bluetooth, ESP32, radio), the offers spread the topology, and every sender picks
its route itself. Checked per chain, A = first node, E = last node:

- chat A -> E and E -> A delivered over the whole chain, route and time recorded;
- internet relay A -> E and E -> A: both ends share their internet ("others may pass it on"), a local HTTP server on
  127.0.0.1 stands in for the internet (never the real internet: the exit's address guard only lets 127.0.0.1 through
  in this test); the page arrives over the whole chain;
- a way switched off by its owner: in a diamond (two ways from A to D) the route moves to the other way at once.
- a relay whose owner switched relaying off (`pause_relay`) is not planned into routes (no "no credit"/"not relaying").

python -I -X utf8 -m unittest tests.test_chain -v
BYTE_CHAIN_SEED=<n> picks other chains; BYTE_CHAIN_REPORT=<file.json> writes the measured timings.
"""
import http.server
import json
import os
import random
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import internet_exit, nearby, route_selection  # noqa: E402
from mesh.node import Node  # noqa: E402

SEED = int(os.environ.get("BYTE_CHAIN_SEED", "20261211"))
CHAINS = int(os.environ.get("BYTE_CHAIN_COUNT", "4"))
NAMES = ["Phone D", "Ultrabook", "PC", "Phone F", "Phone B", "Phone C", "ESP32"]
# How a hop comes up by itself: ("scan", way) = the surroundings scan finds the neighbour over that way and dials,
# ("config", kind) = a fixed connect entry of that kind (cable, internet ... have no scan of their own)
HOP_WAYS = [("scan", "wifi"), ("scan", "lan"), ("scan", "bluetooth"), ("scan", "esp32"), ("scan", "radio"),
            ("config", "cable"), ("config", "internet"), ("config", "bluetooth"), ("config", "wifi")]
ALL_WAYS = [w for w in nearby.WAYS if w != "laser"]
RESULTS = []
PAGE = b"<html><head><title>Local internet</title></head><body><h1>Chain page</h1><p>" + b"byte " * 400 + b"</p></body></html>"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait(cond, secs=30, step=0.2):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(step)
    return False


def kind_of(hop):
    return nearby.WAYS[hop[1]][1] if hop[0] == "scan" else hop[1]


class LocalInternet:
    """Stand-in for the internet: one page on 127.0.0.1."""

    def __init__(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(PAGE)))
                self.end_headers()
                self.wfile.write(PAGE)

            def log_message(self, *a):
                pass
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/page"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Mesh:
    """Nodes in one temp folder; build(names, hops) links them as a line, extra edges optional."""

    def __init__(self):
        self.folder = tempfile.mkdtemp(prefix="byte-chain-")
        self.nodes = []

    def node(self, name, exit_=False, **kw):
        c = {"name": name, "data_dir": os.path.join(self.folder, name), "join_key": "44" * 32, "token": "t", "pause_relay": False, "markup": 0,
             "app_port": free_port(), "relay_free": True,   # free relays: these tests check ways, not prices
             "settings": {"profile": "cheapest"}, "listen": [], "connect": [],
             "nearby": {"interval": 1, "allowed": ALL_WAYS}, "contacts_only": False,   # gate: tests/test_contacts.py
             "privacy": {"relays": 0}}   # ways as such: the Relays default is 3 since 14.12. (tests/test_privacy.py tests it)
        if exit_:   # shares its internet for free and lets others pass it on (switch "Others may pass on my internet")
            c["exit"] = {"active": True, "free": True, "direct_only": False}
        c.update(kw)
        p = os.path.join(self.folder, name + ".json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(c, f)
        n = Node(p)
        n.nearby.drivers = {w: nearby.ExternalDriver(w) for w in ALL_WAYS}   # platform-reported ways, no UDP here
        self.nodes.append(n)
        return n

    def link(self, a, b, hop):
        """a reaches b over this way: b listens with the kind of the way, a dials by itself (config or scan)."""
        port, kind = free_port(), kind_of(hop)
        b.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": kind})
        if hop[0] == "config":
            a.cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": kind})
        else:
            a.pending_reports = getattr(a, "pending_reports", []) + [(hop[1], {
                "id": b.signing_key.id, "name": b.name, "host": "127.0.0.1", "port": port, "signal": 80, "rtt_ms": 5})]

    def start(self):
        for n in self.nodes:
            n.online = True
            n.start()
        for n in self.nodes:
            reps = getattr(n, "pending_reports", [])
            if reps:
                n.nearby.set_on(True)
                for way in {w for w, _ in reps}:
                    n.nearby.report(way, True, "ready", [it for w, it in reps if w == way])

    def stop(self):
        for x in self.nodes:
            x.running = False
            x.nearby.on = False
            for l in list(x.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(self.folder, ignore_errors=True)


def chat(a, b, text):
    t0 = time.perf_counter()
    r = a.send_chat(b.signing_key.id, text)
    ms = (time.perf_counter() - t0) * 1000
    return r, ms


class RandomChains(unittest.TestCase):
    """CHAINS random lines of 3-5 nodes, random way per hop, everything automatic, both directions."""

    @classmethod
    def setUpClass(cls):
        cls.patch = mock.patch.object(internet_exit, "public_ip", lambda ip: ip == "127.0.0.1")
        cls.patch.start()
        cls.web = LocalInternet()

    @classmethod
    def tearDownClass(cls):
        cls.web.close()
        cls.patch.stop()
        out = os.environ.get("BYTE_CHAIN_REPORT")
        if out:
            with open(out, "w", encoding="utf-8") as f:
                json.dump({"seed": SEED, "chains": RESULTS}, f, indent=1, ensure_ascii=False)
        for r in RESULTS:
            sys.stderr.write(f"\n  chain {r['nr']}: {r['line']}\n")
            for k in ("chat_ae", "chat_ea", "web_ae", "web_ea"):
                if k in r:
                    sys.stderr.write(f"    {k}: {r[k]['ms']} ms ({r[k]['route_ms']} ms on the route)\n")

    def test_chains(self):
        rng = random.Random(SEED)
        for nr in range(1, CHAINS + 1):
            n = rng.randint(3, 5)
            names = rng.sample(NAMES, n)
            hops = [rng.choice(HOP_WAYS) for _ in range(n - 1)]
            if nr == 1:   # the first chain uses distinct ways so every run mixes at least three kinds
                sc = rng.sample([h for h in HOP_WAYS if h[0] == "scan"], 2)
                hops = [sc[0], ("config", "internet"), sc[1], ("config", "cable")][:n - 1]
            with self.subTest(chain=nr):
                self.run_chain(nr, names, hops)

    def run_chain(self, nr, names, hops):
        m = Mesh()
        try:
            ns = [m.node(x, exit_=(i in (0, len(names) - 1))) for i, x in enumerate(names)]
            for i, hop in enumerate(hops):
                m.link(ns[i], ns[i + 1], hop)
            line = names[0] + "".join(f" -{kind_of(h)}({h[0]})- {names[i + 1]}" for i, h in enumerate(hops))
            t0 = time.perf_counter()
            m.start()
            a, e = ns[0], ns[-1]
            ids = [x.signing_key.id for x in ns]

            def ready():
                ra = a.routes_for("send", {"type": "payment", "node": ids[-1]}, 2500)["chosen"]
                re_ = e.routes_for("send", {"type": "payment", "node": ids[0]}, 2500)["chosen"]
                return ra and re_ and ra["hops"] == ids[1:] and re_["hops"] == ids[-2::-1]
            self.assertTrue(wait(ready, 60), f"chain {nr} did not come up by itself: {line}")
            setup_ms = round((time.perf_counter() - t0) * 1000)
            ra = a.routes_for("send", {"type": "payment", "node": ids[-1]}, 2500)["chosen"]
            self.assertEqual(ra["kinds"], [kind_of(h) for h in hops])          # the ways really are the drawn ones
            res = {"nr": nr, "seed": SEED, "line": line, "nodes": len(ns), "hops": len(hops),
                   "kinds": ra["kinds"], "setup_ms": setup_ms}

            # chat both ways
            for key, s, d in (("chat_ae", a, e), ("chat_ea", e, a)):
                text = f"chain {nr} {s.name} to {d.name}"
                r, ms = chat(s, d, text)
                self.assertEqual(r["state"], "delivered", f"{key} {line}: {r}")
                self.assertEqual(r["stat"]["route"], [x.name for x in (ns if s is a else ns[::-1])])
                self.assertTrue(any(c["text"] == text and c["direction"] == "in" for c in d.chat))
                res[key] = {"ms": round(ms, 1), "route_ms": r["stat"]["duration_ms"], "route": r["stat"]["route"]}

            # internet relay both ways (A uses E's internet, E uses A's), over the whole chain
            for key, s, d in (("web_ae", a, e), ("web_ea", e, a)):
                t1 = time.perf_counter()
                g = s.browse({"type": "web", "max_response": 200000}, self.web.url, "reader_mode")
                ms = (time.perf_counter() - t1) * 1000
                self.assertIn("Chain page", g["html"])
                self.assertEqual(g["stat"]["route"], [x.name for x in (ns if s is a else ns[::-1])])
                self.assertEqual(g["stat"]["cost"], 0)
                res[key] = {"ms": round(ms, 1), "route_ms": g["stat"]["duration_ms"], "bytes": g["stat"]["bytes"],
                            "route": g["stat"]["route"]}
            RESULTS.append(res)
        finally:
            m.stop()


class WaySwitchedOff(unittest.TestCase):
    """Diamond A -wifi(scan)- B -cable- D and A -bluetooth(scan)- C -radio- D: A switches off the way its route uses,
    the route moves to the other way at once; chat keeps working both ways."""

    def test_route_moves_to_the_other_way(self):
        m = Mesh()
        try:
            a, b, c, d = (m.node(x) for x in ("A", "B", "C", "D"))
            m.link(a, b, ("scan", "wifi"))
            m.link(a, c, ("scan", "bluetooth"))
            m.link(b, d, ("config", "cable"))
            m.link(c, d, ("config", "radio"))
            m.start()
            did = d.signing_key.id
            self.assertTrue(wait(lambda: len(a.routes_for("send", {"type": "payment", "node": did}, 2500)["list"]) == 2, 60))
            r, ms1 = chat(a, d, "over the first way")
            self.assertEqual(r["state"], "delivered")
            first = r["stat"]["route"]
            used = a.links[b.signing_key.id if first[1] == "B" else c.signing_key.id].kind
            off = [w for w, v in nearby.WAYS.items() if v[1] == used]
            t0 = time.perf_counter()
            a.nearby.set_allowed([w for w in ALL_WAYS if w not in off])        # the owner switches that way off
            r, ms2 = chat(a, d, "after the way went off")
            move_ms = (time.perf_counter() - t0) * 1000
            self.assertEqual(r["state"], "delivered", r)
            second = r["stat"]["route"]
            self.assertNotEqual(first[1], second[1])
            other = b if second[1] == "B" else c
            self.assertNotEqual(a.links[other.signing_key.id].kind, used)
            time.sleep(3)                                                     # the switched-off way stays off
            self.assertTrue(all(l.kind != used for l in a.links.values() if l.open))
            time.sleep(0.5)                                                   # the fresh offers travel one hop
            r, ms3 = chat(d, a, "back over the other way")                    # not stored at the cut relay
            self.assertEqual(r["state"], "delivered", r)
            self.assertEqual(r["stat"]["route"][1], second[1])
            sys.stderr.write(f"\n  switch-off: A->D first {first} over {used}; way off + chat {round(move_ms, 1)} ms over {second}; "
                             f"D->A back {round(ms3, 1)} ms over {r['stat']['route']}\n")
            RESULTS.append({"nr": "switch-off", "line": f"A->D first {first} over {used}, then {second}",
                            "chat_before": {"ms": round(ms1, 1), "route_ms": None},
                            "switch_and_chat_ms": round(move_ms, 1), "back_ms": round(ms3, 1)})
        finally:
            m.stop()


class PausedRelayIsNotPlanned(unittest.TestCase):
    """A relay with relaying switched off is left out of route planning instead of failing the sender."""

    def test_offer_and_routes(self):
        topo = {"S": {"name": "S", "price": 0, "links": [{"to": "R", "kind": "bluetooth"}]},
                "R": {"name": "R", "price": 0, "links": [{"to": "S", "kind": "bluetooth"}, {"to": "T", "kind": "wifi"}]},
                "T": {"name": "T", "price": 0, "links": [{"to": "R", "kind": "wifi"}]}}
        self.assertEqual(route_selection.routes(topo, "S", "T"), [["R", "T"]])
        topo["R"]["relay_paused"] = True
        self.assertEqual(route_selection.routes(topo, "S", "T"), [])
        self.assertEqual(route_selection.routes(topo, "S", "R"), [["R"]])   # still reachable as a destination
        m = Mesh()
        try:
            n = m.node("R", pause_relay=True)
            self.assertTrue(n.offer()["relay_paused"])
            n.settings({"pause_relay": False})
            self.assertNotIn("relay_paused", n.offer())
        finally:
            m.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
