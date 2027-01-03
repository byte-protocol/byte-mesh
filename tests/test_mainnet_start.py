"""Main network by default (0.64, task 06ed): the bundled block is fair (everything on the rule account, nothing to anyone),
files of another network move aside, and the round reward runs in the node (beacon, wage tickets, settlement) so that
every device starts at 0 and earns from round 0 on. The rounds here are lab rounds of a developer block (10 s)."""
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from mesh import fairnet, lottery, network, reward, testnet, units  # noqa: E402
from mesh.node import Node  # noqa: E402

ROUND_S = 10


def config(folder, name, port, connect=None, **kw):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "61" * 32, "token": "t", "app_port": 0,
         "pause_relay": False, "price": 0, "privacy": {"relays": 0}, "contacts_only": False,
         "exit": {"active": False, "free": False, "markup": 1},   # tests: no exit unless asked (factory default ON since 21.12., tests/test_gateway_default_on.py)
         "listen": [{"host": "127.0.0.1", "port": port, "kind": "wifi"}],
         "connect": [{"host": "127.0.0.1", "port": p, "kind": "wifi"} for p in (connect or [])]}
    c.update(kw)
    p = os.path.join(folder, name + ".json")
    with open(p, "w") as f:
        json.dump(c, f)
    return p


class Bundled(unittest.TestCase):
    def test_main_block_is_fair(self):
        g = network.load_main()
        self.assertIsNotNone(g)
        self.assertTrue(network.is_main(g))
        self.assertEqual(g["allocation"], [])                                  # circulation 0, minted later (85c1)
        # the block names its total in ITS rule (2^80 units a round since the block of 0.128, task fed9; 21 YB before)
        self.assertEqual(g["max_supply"], reward.schedule(g["units_per_byte"], fairnet.supply(g))["total"])
        self.assertNotEqual(g["network"], testnet.load()["network"])
        self.assertEqual(g["round_s"], reward.FINE_ROUND_S if fairnet.supply(g) == units.SUPPLY_HALVING else reward.LEGACY_ROUND_S)   # 1000 s since the fine halving (0.133)
        self.assertNotIn("dev", g)

    def test_default_is_main_test_only_on_request(self):
        self.assertEqual(network.kind({}), network.MAIN)
        self.assertEqual(network.kind({"network": "testnet"}), network.TEST)
        self.assertEqual(network.kind({"network": "anything"}), network.MAIN)

    def test_link_key_same_for_every_network(self):
        # the update path: a node of the old network (0.63) must still link to get the new version over BYTE
        k = bytes.fromhex("11" * 32)
        main, test = network.load_main()["network"], testnet.load()["network"]
        self.assertEqual(network.link_key(k, main), network.link_key(k, test))
        self.assertEqual(network.link_key(k, main), testnet.link_key(k))

    def test_dev_block_never_main(self):
        g = fairnet.make("lab", int(time.time()), round_s=ROUND_S, dev=True, seed=None)
        fairnet.check(g)
        self.assertFalse(network.is_main(g))
        g2 = fairnet.make("lab", int(time.time()), round_s=ROUND_S, seed=None)   # lab rounds without the dev flag: refused
        with self.assertRaises(Exception):
            fairnet.check(g2)


class Separation(unittest.TestCase):
    def test_old_network_files_move_aside_keys_stay(self):
        with tempfile.TemporaryDirectory() as d:
            p = config(d, "A", 0)
            data = os.path.join(d, "A")
            os.makedirs(data)
            for f, body in (("ledger.json", "{}"), ("ledger-abc.journal", "{}"), ("names.json", "{}"),
                            ("payments.json", "{}"), ("chat.json", "[]"), ("contact-book.json", "{}")):
                with open(os.path.join(data, f), "w") as fh:
                    fh.write(body)
            n = Node(p)
            self.assertEqual(n.ledger.network, network.load_main()["network"])
            self.assertEqual(n.ledger.balance(), 0)
            kept = os.listdir(os.path.join(data, network.KEEP_DIR))
            self.assertEqual(len(kept), 1)
            moved = sorted(os.listdir(os.path.join(data, network.KEEP_DIR, kept[0])))
            self.assertEqual(moved, ["ledger-abc.journal", "ledger.json", "names.json", "payments.json"])
            for f in ("chat.json", "contact-book.json", "keys.json"):
                self.assertTrue(os.path.exists(os.path.join(data, f)), f)
            self.assertEqual(network.marker(data)["network"], n.ledger.network)
            st = n.status()
            self.assertEqual(st["network"]["kind"], "main")
            self.assertEqual(st["network"]["label"], "BYTE mainnet")
            n.running = False
            # second start: same network, nothing moves again
            Node(p).running = False
            self.assertEqual(os.listdir(os.path.join(data, network.KEEP_DIR)), kept)


class RoundsInTheNode(unittest.TestCase):
    """Three relays in a line, a developer block with 10-s rounds: the relays with a verified chip (here: lab places,
    config lab_places) earn from round 0, the one without a chip relays but gets no reward (owner 16.12.2026 13:52),
    all derive the same."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        # like the real start: the devices are up and linked before the genesis moment (3.1.2027 18:15:05)
        g = fairnet.make("lab start", int(time.time()) + 8, round_s=ROUND_S, dev=True, seed=None)
        base = 18630
        names_ = ("A", "B", "C")
        cls.k = {}
        for i, n in enumerate(names_):
            p = config(cls.dir, n, base + i, [base + i - 1] if i else [])
            os.makedirs(os.path.join(cls.dir, n), exist_ok=True)
            with open(os.path.join(cls.dir, n, "genesis.json"), "w") as f:
                json.dump(g, f)
            cls.k[n] = Node(p)
        lab_places = {cls.k[n].account.id: f"L:lab-{n}" for n in ("A", "B")}   # C: no chip, no relay reward
        for x in cls.k.values():
            x.cfg["lab_loopback"] = True
            x.cfg["lab_places"] = dict(lab_places)
            x.cfg["wage_ticket"] = lottery.MIN_LOT   # off by default since 0.89 (place lot): switched on here to test the ticket path
            x.online = True
            x.start()

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()

    def rule(self, k):
        return sorted((q["to"], q["amount"], q["counter"]) for q in k.ledger.entries() if reward.is_rule(q))

    def test_rounds_pay_and_agree(self):
        a, b, c = (self.k[n] for n in "ABC")
        t0 = time.time()
        while time.time() - t0 < 8 + 9 * ROUND_S and min(x.rounds.settled for x in (a, b, c)) < 5:
            time.sleep(0.5)
        self.assertGreaterEqual(min(x.rounds.settled for x in (a, b, c)), 5, [x.rounds.status() for x in (a, b, c)])
        # chip rule (owner 15.12. 23:39 one place per chip, 16.12. 13:52 reward only with a chip): A and B have a lab
        # place and earn, C has none, relays and never gets a rule receipt
        self.assertGreater(sum(x.ledger.available() for x in (a, b)), 0, [x.rounds.status() for x in (a, b, c)])
        self.assertEqual([q for q in self.rule(a) if q[0] == c.account.id], [], "the device without a chip was paid")
        self.assertEqual(c.ledger.available(), 0)
        self.assertFalse(c.place_state()["reward"])
        self.assertTrue(a.place_state()["reward"] and a.place_state()["own_place"])
        upto = min(x.rounds.settled for x in (a, b, c))
        mine = [[q for q in self.rule(x) if q[2] >> reward.COUNTER_SHIFT <= upto] for x in (a, b, c)]
        if not (mine[0] == mine[1] == mine[2]):
            for r in range(upto + 1):
                ins = [x.rounds.inputs.get(r) for x in (a, b, c)]
                if not (ins[0] == ins[1] == ins[2]):
                    print("round", r, "differs:", *ins, sep=" | ")
        self.assertEqual(mine[0], mine[1])
        self.assertEqual(mine[1], mine[2])
        # the chip places earn their free place lot from round 0 (role «relay», 0.89); wage tickets were bought once there
        # was money (setting wage_ticket above), and paid out to drawn relays (role «route»)
        roles = {q["chip"]["role"] for q in a.ledger.entries() if reward.is_rule(q)}
        self.assertIn("relay", roles)
        self.assertNotIn("start", roles)
        self.assertIn("route", roles, a.rounds.status())
        self.assertTrue(any(q.get("reference", "").startswith(lottery.ROUTE_PREFIX) for q in a.ledger.entries()))
        st = a.status()["rounds"]
        self.assertTrue(st["on"])
        self.assertGreater(sum(x.status()["rounds"]["paid_to_me"] for x in (a, b, c)), 0)


class AcrossNetworks(unittest.TestCase):
    """A node of the old test network still links to a main-network node (chat, updates), but no data of one network
    gets into the other: receipts, names and beacon stay apart."""

    def test_link_yes_data_no(self):
        for d in [tempfile.mkdtemp()]:   # left for the OS: Windows keeps the event file of a stopped node open a moment
            m = Node(config(d, "Main", 18660))
            t = Node(config(d, "Test", 18661, [18660], network="testnet"))
            try:
                for x in (m, t):
                    x.online = True
                    x.start()
                t0 = time.time()
                while time.time() - t0 < 20 and not (m.links and t.links and m.topo.get(t.signing_key.id)):
                    time.sleep(0.3)
                self.assertTrue(m.links and t.links, "no link between the networks")
                self.assertNotEqual(m.ledger.network, t.ledger.network)
                lm = next(iter(m.links.values()))
                self.assertFalse(m.same_network(lm))
                time.sleep(3)   # offers, ledger pages and names went both ways meanwhile
                # the test network's Genesis receipts never reach the main ledger
                self.assertFalse([q for q in m.ledger.entries() if q.get("network") != m.ledger.network])
                self.assertFalse([q for q in t.ledger.entries() if q.get("network") == m.ledger.network])
            finally:
                for x in (m, t):
                    x.running = False
                    for l in list(x.links.values()):
                        l.close()


if __name__ == "__main__":
    unittest.main()
