"""Tests: route selection (profiles, checkboxes, fairness) and a whole run with three nodes over 127.0.0.1
(Phone D -Bluetooth- Ultrabook -Wi-Fi- PC; the kinds are only labels here, the device tests run over real transports).

python -m unittest discover -s tests -v      (needs internet for the exit: example.com)
"""
import json
import os
import random
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import route_selection  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def topo_from(edge_list, prices):
    t = {k: {"name": k, "price": p, "links": []} for k, p in prices.items()}
    for a, b, kind, kbit in edge_list:
        t[a]["links"].append({"to": b, "kind": kind, "kbit": kbit, "rtt_ms": 20})
        t[b]["links"].append({"to": a, "kind": kind, "kbit": kbit, "rtt_ms": 20})
    return t


class RouteSelection(unittest.TestCase):
    def setUp(self):
        # S -bt- A -wlan- Z ; S -wlan- B -internet- Z ; S -mobile- C -sat- Z
        self.t = topo_from([("S", "A", "bluetooth", 1500), ("A", "Z", "wifi", 50000),
                            ("S", "B", "wifi", 60000), ("B", "Z", "internet", 80000),
                            ("S", "C", "cellular", 2000), ("C", "Z", "satellite", 500)],
                           {"S": 0, "A": 110, "B": 130, "C": 0, "Z": 0})   # rates: A 1:1+10 %, B 1:1+30 %, C free

    def candidates(self, profile="cheapest", checks=None, bytes_=100_000):
        allowed = route_selection.allowed_kinds(profile, checks)
        return [route_selection.evaluate(self.t, "S", w, 2, bytes_)
                for w in route_selection.routes(self.t, "S", "Z", allowed)]

    def test_cheapest_is_default_and_lowest_price(self):
        r = route_selection.choose(self.candidates(), rng=random.Random(1))
        self.assertEqual(r["chosen"]["names"], ["C", "Z"])   # free relay C + destination 2

    def test_fast(self):
        r = route_selection.choose(self.candidates("fast"), "fast", rng=random.Random(1))
        self.assertEqual(r["chosen"]["names"], ["B", "Z"])

    def test_offline_removes_internet(self):
        for c in self.candidates("offline"):
            self.assertNotIn("internet", c["kinds"])

    def test_checkboxes_are_strict(self):
        # Example: internet no, satellite yes, phone yes, Bluetooth no
        h = {"internet": False, "satellite": True, "cellular": True, "bluetooth": False, "wifi": False}
        ks = self.candidates("fast", h)
        self.assertEqual([c["names"] for c in ks], [["C", "Z"]])
        for _ in range(500):
            r = route_selection.choose(ks, "fast", rng=random.Random(_))
            self.assertTrue(set(r["chosen"]["kinds"]) <= {"satellite", "cellular"})

    def test_offline_prefers_detour_without_internet(self):
        # two routes without internet: direct (cheap) and via a relay (more expensive, longer)
        t = topo_from([("S", "Z", "wifi", 50000), ("S", "M", "bluetooth", 1000), ("M", "Z", "wifi", 50000),
                       ("S", "I", "internet", 90000), ("I", "Z", "internet", 90000)], {"S": 0, "M": 100, "I": 120, "Z": 0})
        allowed = route_selection.allowed_kinds("offline", None)
        ks = [route_selection.evaluate(t, "S", w, 0, 1500) for w in route_selection.routes(t, "S", "Z", allowed)]
        self.assertEqual(len(ks), 2)
        r = route_selection.choose(ks, "offline", rng=random.Random(3))
        self.assertEqual(r["chosen"]["names"], ["M", "Z"])
        self.assertEqual([c["names"] for c in r["list"]], [["M", "Z"], ["Z"]])
        r = route_selection.choose([route_selection.evaluate(t, "S", w, 0, 1500)
                                    for w in route_selection.routes(t, "S", "Z")], "cheapest", rng=random.Random(3))
        self.assertEqual(r["chosen"]["names"], ["Z"])

    def test_no_route(self):
        h = {a: False for a in route_selection.KINDS}
        r = route_selection.choose(self.candidates(checks=h))
        self.assertIsNone(r["chosen"])

    def test_fairness_share_and_limits(self):
        t = topo_from([("S", "Old", "wifi", 50000), ("Old", "Z", "wifi", 50000),
                       ("S", "New", "wifi", 50000), ("New", "Z", "wifi", 50000),
                       ("S", "Pricey", "wifi", 50000), ("Pricey", "Z", "wifi", 50000)],
                      {"S": 0, "Old": 120, "New": 120, "Pricey": 900, "Z": 0})
        ks = [route_selection.evaluate(t, "S", w, 0, 10000) for w in route_selection.routes(t, "S", "Z")]
        rng = random.Random(7)
        usage = {"Old": 500, "New": 0, "Pricey": 0}
        n, new, pricey = 20000, 0, 0
        for _ in range(n):
            # same price: without fairness the sort order wins, here we put "Old" first
            ks.sort(key=lambda c: c["names"][0] != "Old")
            r = route_selection.choose(ks, "cheapest", usage, rng)
            new += r["chosen"]["names"][0] == "New"
            pricey += r["chosen"]["names"][0] == "Pricey"
        self.assertEqual(pricey, 0)                       # the price limit holds
        self.assertTrue(0.05 < new / n < 0.09, new / n)   # about 7 % for the little-used one


def make_config(folder, name, app_port, **kw):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "11" * 32, "token": "t", "pause_relay": False, "markup": 0,
         "app_port": app_port, "price": 0, "settings": {"profile": "cheapest"},
         "contacts_only": False,   # mesh tests without the contact gate (tests/test_contacts.py tests it)
         "privacy": {"relays": 0}, "exit": {"active": False, "free": False, "markup": 1}}   # tests: no exit unless asked (factory default ON since 21.12., tests/test_gateway_default_on.py)
    c.update(kw)
    c.setdefault("privacy", {}).setdefault("relays", 0)
    p = os.path.join(folder, name + ".json")
    json.dump(c, open(p, "w"))
    return p


class Run(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        # prices (mesh/pricing.py): PC relays 1:1 and shares internet at 1:1 (+0 %), the Ultrabook relays at 50 % and shares at
        # 1:1 + 100 % (the ceiling since 0.182, task ce08; until 0.181 PC 1:1 + 100 % and Ultrabook 1:1 + 300 %)
        cls.pc_config = make_config(o, "PC", 18490, markup=0,
                                    connect=[{"host": "127.0.0.1", "port": 18471, "kind": "wifi"}],
                                    exit={"active": True, "markup": 0, "free": False},
                                    services=[{"name": "bulletin_board", "title": "PC bulletin board", "folder": "pages/pc",
                                              "price": 0}])
        mac = make_config(o, "Ultrabook", 18491, markup=0, wage=50,
                          listen=[{"host": "127.0.0.1", "port": 18471, "kind": "wifi"},
                                  {"host": "127.0.0.1", "port": 18472, "kind": "bluetooth"}],
                          exit={"active": True, "markup": 100, "free": False},
                          services=[{"name": "workshop", "title": "Ultrabook workshop", "folder": "pages/laptop",
                                    "price": 0}])
        nok = make_config(o, "Phone D", 18492, connect=[{"host": "127.0.0.1", "port": 18472, "kind": "bluetooth"}])
        cls.k = {n: Node(p) for n, p in (("PC", cls.pc_config), ("Ultrabook", mac), ("Phone D", nok))}
        g = create_genesis("BYTE-network-test", [[cls.k[n].account.id, 1_000_000_000] for n in ("Phone D", "Ultrabook", "PC")])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        cls.wait_topology(cls.k["Phone D"], 3)

    @staticmethod
    def wait_topology(k, n, s=30):
        t0 = time.time()
        while time.time() - t0 < s:
            if len(k.topo) >= n and all(l.kbit for l in k.links.values()) and len(route_selection.edges(k.topo)) >= 4:
                return
            time.sleep(0.3)
        raise AssertionError("Topology not complete")

    def balances(self):
        return {n: x.ledger.balance() for n, x in self.k.items()}

    def test_1_web_over_two_hops_cheapest(self):
        nok = self.k["Phone D"]
        before = self.balances()
        g = nok.browse({"type": "web"}, "https://example.com/", "size")
        self.assertEqual(g["stat"]["route"], ["phone D", "Ultrabook", "PC"])   # cheapest: relay 0.5 + exit 1 < exit 2
        r = nok.browse({"type": "web", "max_response": 200000}, "https://example.com/", "reader_mode")
        self.assertIn("Example Domain", r["html"])
        self.assertEqual(r["stat"]["price_per_byte"], 1.5)
        self.assertEqual(r["stat"]["rate"], 150)
        time.sleep(2)
        after = self.balances()
        st = r["stat"]["bytes"] + g["stat"]["bytes"]
        self.assertEqual(before["phone D"] - after["phone D"], 150 * st)   # units: rate 150 per byte
        self.assertEqual(after["Ultrabook"] - before["Ultrabook"], 50 * st)   # the relay: exactly its wage of 50 % (50 units per byte)
        self.assertEqual(after["PC"] - before["PC"], 100 * st)
        self.assertEqual(sum(after.values()), 3_000_000_000)
        # all three see the same balances (reconciliation)
        for x in self.k.values():
            self.assertEqual({n: x.ledger.balance(y.account.id) for n, y in self.k.items()}, after)

    def test_2_fast_takes_direct_exit(self):
        nok = self.k["Phone D"]
        nok.cfg["settings"]["profile"] = "fast"
        try:
            g = nok.browse({"type": "web"}, "https://example.com/", "size")
            self.assertEqual(g["stat"]["route"], ["Phone D", "Ultrabook"])
        finally:
            nok.cfg["settings"]["profile"] = "cheapest"

    def test_3_internal_page(self):
        nok = self.k["Phone D"]
        z = next(s for s in nok.targets()["pages"] if s["service"] == "workshop")
        r = nok.browse({"type": "page", "node": z["node"], "service": "workshop"}, "", "full")
        self.assertIn("Ultrabook workshop", r["html"])
        self.assertIn("data:image/jpeg;base64", r["html"])
        self.assertEqual(r["stat"]["cost"], 0)
        z = next(s for s in nok.targets()["pages"] if s["service"] == "bulletin_board")
        r = nok.browse({"type": "page", "node": z["node"], "service": "bulletin_board"}, "", "reader_mode")
        self.assertIn("PC bulletin board", r["html"])
        self.assertEqual(r["stat"]["route"], ["Phone D", "Ultrabook", "PC"])

    def test_4_gift_and_free_sharing(self):
        nok, pc = self.k["Phone D"], self.k["PC"]
        before = self.balances()
        r = nok.pay(pc.signing_key.id, 77700, gift=True)
        self.assertTrue(r["head"]["accepted"])
        time.sleep(1.5)
        after = self.balances()
        self.assertEqual(after["PC"] - before["PC"], 77700 + round(r["stat"]["shares"]["PC"] * 100))   # shares are BYTE, the ledger units
        # Free sharing: PC exit and Ultrabook relaying at price 0. Free means "direct only";
        # here the PC explicitly allows relaying (switch "Others may pass on my internet").
        self.k["PC"].settings({"free": True, "exit": {"direct_only": False}})
        self.k["Ultrabook"].settings({"free": True})
        time.sleep(1.5)
        try:
            r = nok.browse({"type": "web"}, "https://example.com/", "size")
            self.assertEqual(r["stat"]["cost"], 0)
        finally:
            self.k["PC"].settings({"free": False})
            self.k["PC"].settings({"exit": {"direct_only": None}})   # back to the default
            self.k["Ultrabook"].settings({"free": False})
            time.sleep(1.5)

    def test_5_chat_with_store_and_forward(self):
        nok, pc = self.k["Phone D"], self.k["PC"]
        r = nok.send_chat(pc.signing_key.id, "Hello PC, direct")
        self.assertEqual(r["state"], "delivered")
        self.assertEqual(pc.chat[-1]["text"], "Hello PC, direct")
        # the PC goes away
        pc.running = False
        for l in list(pc.links.values()):
            l.close()
        time.sleep(2)
        r = nok.send_chat(pc.signing_key.id, "Hello PC, later")
        self.assertEqual(r["state"], "stored at Ultrabook")
        # the PC comes back (same keys): the Ultrabook delivers, the confirmation runs back to the Phone D
        fresh = Node(self.pc_config)
        fresh.online = True
        fresh.start()
        self.k["PC"] = fresh
        t0 = time.time()
        while time.time() - t0 < 20 and nok.chat[-1]["state"] != "delivered":
            time.sleep(0.3)
        self.assertEqual(nok.chat[-1]["state"], "delivered")
        self.assertEqual(fresh.chat[-1]["text"], "Hello PC, later")

    def test_7_free_internet_direct_only(self):
        """Internet shared for free goes only to direct neighbors; the second hop is refused by the sharer."""
        pc, mac, nok = self.k["PC"], self.k["Ultrabook"], self.k["Phone D"]
        self.wait_topology(nok, 3)
        old = dict(pc.cfg["exit"])
        try:
            pc.settings({"exit": {"active": True, "free": True}})   # free -> direct only (default)
            self.assertTrue(pc.direct_only())
            time.sleep(1.5)
            route = [mac.signing_key.id, pc.signing_key.id]
            error = ""
            for _ in range(20):                                        # Phone D -> Ultrabook -> PC: refused by the sharer
                try:                                                   # (request directly: route choice no longer offers it)
                    header, _, _ = nok.request(route, 0, {"kind": "web", "url": "https://example.com/", "form": "size"},
                                               64 * 1024)
                    error = "accepted" if header.get("ok") else header.get("text", "")
                    if "only directly" in error or error == "accepted":
                        break
                    time.sleep(0.5)
                except ValueError as f:
                    error = str(f)
                    if "only directly" in error:
                        break
                    time.sleep(0.5)                                    # route not open again yet
            self.assertIn("only directly", error)
            for _ in range(20):                                        # offer with direct_only has reached the Phone D
                if nok.topo.get(pc.signing_key.id, {}).get("exit", {}).get("direct_only"):
                    break
                time.sleep(0.25)
            self.assertTrue(all(len(c["hops"]) == 1 for c in mac.routes_for("browse", {"type": "web"}, 3000)["list"]))
            self.assertTrue(all(c["hops"][-1] != pc.signing_key.id
                                for c in nok.routes_for("browse", {"type": "web"}, 3000)["list"]))   # no relayed route
            g = mac.browse({"type": "web"}, "https://example.com/", "size", hops=[pc.signing_key.id])
            self.assertEqual(g["stat"]["route"], ["Ultrabook", "PC"])      # direct neighbor: allowed
            pc.settings({"exit": {"direct_only": False}})            # "Others may pass it on"
            time.sleep(1.5)
            g = nok.browse({"type": "web"}, "https://example.com/", "size", hops=route)
            self.assertEqual(g["stat"]["route"], ["Phone D", "Ultrabook", "PC"])
        finally:
            pc.settings({"exit": dict(old, nur_direkt=None)})

    def test_8_restarted_neighbor_replaces_dead_link(self):
        """A neighbour that restarted dials again; the other side still holds the dead link and must take the new one."""
        pc, mac = self.k["PC"], self.k["Ultrabook"]
        with pc.lock:
            pc.links.pop(mac.signing_key.id)                          # PC "restarted": forgets its link without closing
        dead = mac.links[pc.signing_key.id]
        time.sleep(6)                                                  # redial while the old link still looks alive
        self.assertIs(mac.links[pc.signing_key.id], dead)              # fresh link: the duplicate is refused
        dead.last_rx -= 100                                            # nothing received for 100 s: dead
        t0 = time.time()
        while time.time() - t0 < 15 and mac.links.get(pc.signing_key.id) is dead:
            time.sleep(0.3)
        self.assertIsNot(mac.links.get(pc.signing_key.id), dead)
        self.assertFalse(dead.open)
        while time.time() - t0 < 15 and not (mac.signing_key.id in pc.links and pc.links[mac.signing_key.id].open):
            time.sleep(0.3)
        self.assertTrue(pc.links[mac.signing_key.id].open)

    def test_6_relay_sees_no_content(self):
        mac = self.k["Ultrabook"]
        text = json.dumps(mac.events, ensure_ascii=False)
        self.assertNotIn("Hello PC", text)
        self.assertNotIn("Example Domain", text)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
