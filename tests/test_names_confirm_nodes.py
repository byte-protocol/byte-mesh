"""Confirmed names on REAL nodes with a network split (127.0.0.1; mesh/names.py, node.py names_certify; task e220).

Topology: hub H; confirmers N1, N2, N3 and Alice (A) linked to H. Bob (B) is linked at first (he hears the stakes), then
cut off: his half of the network has no confirmer.

- Split: Bob claims @daniel while cut off -> provisional (not confirmed, no fee receipt, balance unchanged). Alice claims
  the same handle in the half with the confirmers -> confirmed, her fee is certified.
- Merge: Bob dials H again; Alice's certified record reaches him, Alice owns @daniel on Bob's node, Bob's claim is «lost»,
  he paid nothing (balance and counter unchanged), the app hears it as an event.
- Offline claim of a free handle (@bobby) is certified after the merge by Bob's own node (fee paid only now).
- Cache: Bob cut off again still resolves @daniel to Alice, confirmed.
- Withholding: a newer set of Alice reaches Bob through names_query even when his node had only the older one.

python -X utf8 -m unittest tests.test_names_confirm_nodes
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nameprice, names, node as nodemod, notary  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh.units import UNITS_PER_BYTE  # noqa: E402
from tests.test_notary_nodes import free_port, wait  # noqa: E402

B = UNITS_PER_BYTE
WAGE = B                 # daily wage of a relay place in this test network: 1 BYTE (the nodes have no reward rounds)


class ConfirmedNamesWithSplit(unittest.TestCase):
    NAMES = ("H", "N1", "N2", "N3", "A", "B")

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="byte-names-confirm-")
        cls.nodes = {}
        for name in cls.NAMES:
            d = os.path.join(cls.folder, name)
            os.makedirs(d)
            with open(os.path.join(d, "hotspot.json"), "w") as f:
                json.dump({"enabled": False, "share": False, "offers": []}, f)
            c = {"name": name, "data_dir": d, "join_key": "4b" * 32, "privacy": {"relays": 0}, "token": "t", "pause_relay": False,
                 "markup": 0, "app_port": free_port(), "listen": [], "connect": [],
                 "nearby": {"interval": 1, "allowed": [], "on": False}, "contacts_only": False, "lab_loopback": True,
                 "witnesses": 3, "keys_at_rest": "plain", "settings": {"profile": "cheapest"}, "crawler": {"first_s": 3600}}
            p = os.path.join(cls.folder, name + ".json")
            json.dump(c, open(p, "w"))
            cls.nodes[name] = Node(p)
        h = cls.nodes["H"]
        cls.port = {}
        for name in cls.NAMES[1:]:
            port = free_port()
            cls.port[name] = port
            h.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
            if name != "B":
                cls.nodes[name].cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": "wifi"})
        alloc = [[cls.nodes[n].account.id, 1000 * B] for n in ("N1", "N2", "N3", "A", "B")]
        g = create_genesis("BYTE-names-confirm-nodes | units:8", alloc)
        cls.clk = [time.time()]
        nodemod.CP_GRACE_S = 10 ** 9
        for n in cls.nodes.values():
            n.set_genesis(g)
            n.ledger.clock = lambda: cls.clk[0]
            n.names.clock = lambda: cls.clk[0]
            n.names.wage_fn, n.names.round_fn = (lambda r0, r1: (WAGE * 3 * (r1 - r0) // nameprice.DAY_ROUNDS, 3)), (lambda t: 10_000)
            n.start()
        cls.join_b()
        assert wait(lambda: len(h.links) == 5, 30), "not every node linked to H"
        for n in ("N1", "N2", "N3"):
            cls.nodes[n].stake_set(500 * B)
        assert wait(lambda: all(len(x.ledger.stakes) == 3 for x in cls.nodes.values()), 20)
        cls.clk[0] += notary.EPOCH_S
        for x in cls.nodes.values():
            x.ledger._committees.clear()
        assert all(x.ledger.committee().state()["n"] == 3 for x in cls.nodes.values())

    @classmethod
    def join_b(cls):
        b, h = cls.nodes["B"], cls.nodes["H"]
        b._dial_once("127.0.0.1", cls.port["B"])
        assert wait(lambda: h.signing_key.id in b.links and b.links[h.signing_key.id].open, 15), "B did not link to H"

    @classmethod
    def cut_b(cls):
        b, h = cls.nodes["B"], cls.nodes["H"]
        for l in list(b.links.values()):
            l.close()
        assert wait(lambda: not b.links and b.signing_key.id not in h.links, 15), "B still linked"

    @classmethod
    def tearDownClass(cls):
        for n in cls.nodes.values():
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def next_epoch(self):
        """A commit may be revealed one epoch after its certificate (commit-reveal): the shared clock moves on."""
        self.clk[0] += notary.EPOCH_S
        for x in self.nodes.values():
            x.ledger._committees.clear()

    def test_1_split_merge_certified_wins_loser_pays_nothing(self):
        a, b = self.nodes["A"], self.nodes["B"]
        self.cut_b()
        bal_b, ctr_b = b.ledger.available(), b.ledger.counter
        rb = b.names_claim("@daniel")
        # commit-reveal (owner 16.12.2026 15:33): cut off, Bob's node can only prepare the commit; the name is not shown
        # to anybody and nothing is paid until the confirmers certified the commit and, an epoch later, the claim
        self.assertEqual(rb["stage"], "reserved", rb)
        self.assertFalse(rb["confirmed"])
        self.assertEqual(b.names.state("@daniel")["status"], "free", "not even provisional: the name stays hidden")
        self.assertEqual((b.ledger.available(), b.ledger.counter), (bal_b, ctr_b), "no fee while reserved")
        stages = {p["name"]: p["stage"] for p in b.names_info()["pending"]}
        self.assertEqual(stages.get("@daniel"), "reserved", stages)
        self.assertTrue(all(st == "provisional" for n, st in stages.items() if n != "@daniel"), stages)
        self.assertNotIn("@daniel", str(b.names.commits), "the commit hides the name")
        # Bob also takes a second free handle of his while cut off: provisional, no commit (nobody else can take it), no fee
        bobby = names.free_names(b.account.id)[1]
        self.assertEqual(b.names_claim(bobby)["stage"], "provisional")
        self.assertEqual(b.names.state(bobby).get("owner"), b.account.id)
        self.assertFalse(b.names.state(bobby)["confirmed"])
        # Alice claims the same handle where the confirmers are: commit certified now, reveal + fee in the next epoch
        bal_a = a.ledger.available()
        shown = a.names_check("@owner")
        self.assertEqual((shown["price"], shown["days_text"], shown["term_days"]), (nameprice.of_wage(WAGE, "owner"), "≈ 1 day", 365))
        ra = a.names_claim("@owner")
        self.assertEqual(ra["stage"], "reserved", (ra, a.events[-6:]))
        self.assertEqual(a.ledger.available(), bal_a, "nothing paid for the commit")
        self.assertIsNotNone(a.names.commit_bundle(ra["record"]["name"][1:]), "the commit is certified at once")
        self.assertIsNone(a.names.state("@daniel").get("owner"))
        self.next_epoch()
        a._names_certify_tick()
        self.assertTrue(wait(lambda: a.names.state("@daniel").get("confirmed"), 15), (a.names.pending(a.account.id), a.events[-6:]))
        self.assertEqual(a.names.state("@daniel")["owner"], a.account.id)
        fee = shown["price"]
        self.assertEqual(a.ledger.available(), bal_a - fee, "the price shown before the claim is the price charged")
        self.assertEqual(a.names.state("@daniel")["expires"], a.names.state("@daniel")["since"] + names.YEAR)
        self.assertTrue(wait(lambda: all(x.names.state("@daniel").get("owner") == a.account.id
                                         for k, x in self.nodes.items() if k != "B"), 10))
        # merge
        self.join_b()
        self.assertTrue(wait(lambda: b.names.state("@daniel").get("owner") == a.account.id, 20),
                        b.names.state("@daniel"))
        # the certificate of the fee may come one gossip batch (node.GOSSIP_S) after the record (task ada7)
        self.assertTrue(wait(lambda: b.names.state("@daniel")["confirmed"], 10), b.names.state("@daniel"))
        # Bob's node certifies what can still be certified: his commit (certified now), @bobby (free, no fee)
        b._names_certify_tick()
        self.assertTrue(wait(lambda: b.names.state(bobby).get("confirmed"), 15), b.names.pending(b.account.id))
        self.assertEqual(b.ledger.available(), bal_b, "the free name costs nothing")
        h = next(p["rid"] for p in b.names.pending(b.account.id) if p["stage"] == "reserved")
        self.assertIsNotNone(b.names.commit_bundle(h), "Bob's commit got its certificate after the merge")
        # next epoch: the reveal finds the name taken; the reservation is dropped, nothing was ever paid for it
        self.next_epoch()
        b._names_certify_tick()
        self.assertTrue(wait(lambda: not [p for p in b.names.pending(b.account.id) if p["stage"] == "reserved"], 15))
        self.assertTrue(wait(lambda: any("reservation was free" in e["text"] for e in b.events if e["type"] == "name"), 15),
                        [e["text"] for e in b.events if e["type"] == "name"])
        mine = [q for q in b.ledger.redeemed.values() if q["from"] == b.account.id]
        self.assertEqual(mine, [], "no receipt of Bob at all: the free name and the lost reservation cost nothing")
        self.assertEqual(b.names.state("@daniel")["owner"], a.account.id)

    def test_2_certified_name_works_offline_and_withheld_set_arrives(self):
        a, b = self.nodes["A"], self.nodes["B"]
        if not b.links:
            self.join_b()
        st = a.names_set("@daniel", {"": [{"kind": "wallet", "value": a.account.id}, {"kind": "node", "value": "cd" * 32}]})
        self.assertEqual(st["stage"], "confirmed", st)
        # the record travels first (provisional), its certificate right after it
        self.assertTrue(wait(lambda: any(t["value"] == "cd" * 32 for t in b.names.resolve("@daniel")["targets"])
                             and b.names.resolve("@daniel")["confirmed"], 15))
        # cache: Bob cut off, the name still resolves, confirmed
        self.cut_b()
        r = b.names_resolve("@daniel")
        self.assertEqual((r["status"], r["owner"], r["confirmed"]), ("active", a.account.id, True))
        # withholding: Alice sets a newer entry while Bob is away; Bob's node has only the older one
        st2 = a.names_set("@daniel", {"": [{"kind": "wallet", "value": a.account.id}, {"kind": "node", "value": "ef" * 32}]})
        self.assertEqual(st2["stage"], "confirmed")
        self.assertFalse(any(t["value"] == "ef" * 32 for t in b.names.resolve("@daniel")["targets"]))
        # Bob comes back; even without the gossip of new bundles on connect his resolve asks again (names_query + certs)
        self.join_b()
        b.__dict__.setdefault("_name_checked", {})["@daniel"] = 0
        b.names_resolve("@daniel")
        # the record may arrive before its certificate (two messages): wait for both, never for an order
        self.assertTrue(wait(lambda: any(t["value"] == "ef" * 32 for t in b.names.resolve("@daniel")["targets"])
                             and b.names.resolve("@daniel")["confirmed"], 15), b.names.resolve("@daniel"))


    def test_3_price_shown_is_the_price_charged_and_short_names_cost_more(self):
        a = self.nodes["A"]
        if not self.nodes["B"].links:
            self.join_b()
        shown = a.names_check("@alice-two")["price"]          # Alice holds @owner already: no ladder, the same price
        self.assertEqual(shown, nameprice.of_wage(WAGE, "alice-two"))
        self.assertEqual(a.names_check("@alice-two")["replaces"], "@owner", "one @name per wallet: the new one replaces @owner")
        self.assertEqual(a.names_check("alice-two.byte")["price"], shown, "a web name of the same length costs the same")
        self.assertEqual(a.names_check("@al")["price"], nameprice.of_wage(WAGE, "al"), "two letters: 10^7 s of relay wage")
        self.assertEqual(a.names_check("@alic")["price"], nameprice.of_wage(WAGE, "alic"), "five letters: 10^6 s")
        before = a.ledger.available()
        res = a.names_claim("@alice-two")
        self.assertEqual(res["stage"], "reserved", res)
        self.assertEqual(a.names_claim("@alice-two")["already"], True, "a second tap while reserved: nothing new")
        self.next_epoch()
        a._names_certify_tick()
        self.assertTrue(wait(lambda: a.names.state("@alice-two").get("confirmed"), 15), a.names.pending(a.account.id))
        self.assertEqual(before - a.ledger.available(), shown)
        # the rename gave @owner up (record «give», certified): free for everybody, Alice holds one handle
        self.assertTrue(wait(lambda: a.names.state("@owner")["status"] == "free", 15), a.names.state("@owner"))
        self.assertEqual(a.names.state("@owner").get("given"), a.account.id)
        info = a.names_info()
        self.assertEqual([m["name"] for m in info["nicks"]], ["@alice-two"])
        me = next(m for m in info["nicks"] if m["name"] == "@alice-two")
        self.assertEqual((me["renew_price"], me["renew_text"], info["term_days"]), (nameprice.of_wage(WAGE, "owner"), "≈ 1 day", 365))
        self.assertNotIn("nick_limit", info)
        self.assertNotIn("limit", info)


if __name__ == "__main__":
    unittest.main()
