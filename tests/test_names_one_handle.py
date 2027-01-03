"""ONE @name per wallet, any number of web names (owner 1.1.2027 16:38, task b07f).

- A wallet (the chip's purse) holds exactly one handle: the free random name until a chosen one replaces it. A rename
  gives the held handle up with a record of the new op «give» (no fee; the name is free for everybody from that moment,
  the own free name can be taken back for nothing). The confirmers refuse a second handle while the first is not given up
  (names.Names.vote_for); the node gives the old one up itself before it claims the new one (node._give_other_nick).
- Web names (word.byte) have no limit and cost the same as a handle of the same length (mesh/nameprice.py, one word = one
  owner across both forms stays).
- A typed «word.byte» is a web name of its own, «word» and «@word» the one handle (node.names_check: domain / replaces).
Replaces: «3 handles per wallet» (12.12.2026) and «the free name stays yours next to the chosen one» (16.12.2026).

python -X utf8 -m unittest tests.test_names_one_handle
"""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nameprice, names  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from tests.test_names import World as OldWorld, price_of, sr, wire  # noqa: E402
from tests.test_names_confirm import WAGE, World as ConfirmWorld  # noqa: E402


class GiveInTheOlderForm(unittest.TestCase):
    def setUp(self):
        self.w = OldWorld()
        self.n = self.w.names()

    def test_give_frees_the_name_at_once_and_anybody_may_take_it(self):
        k0, k1 = self.w.keys[0], self.w.keys[1]
        self.assertEqual(self.n.add(self.w.claim(0, "@alpha")), "new")
        self.assertEqual(self.n.state("@alpha")["owner"], k0.id)
        self.w.clock.t += 10
        self.assertEqual(self.n.add(sr(k0, "give", "@alpha")), "new")
        s = self.n.state("@alpha")
        self.assertEqual((s["status"], s["given"]), ("free", k0.id), "given up: free from that moment, not after a year")
        self.assertIsNone(self.n.can_claim("@alpha", k1.id))
        self.w.clock.t += 10
        self.assertEqual(self.n.add(self.w.claim(1, "@alpha")), "new")
        self.assertEqual(self.n.state("@alpha")["owner"], k1.id)
        self.assertEqual(self.n.owned_by(k0.id, nick=True), [])

    def test_a_strangers_give_changes_nothing(self):
        k0, k1 = self.w.keys[0], self.w.keys[1]
        self.n.add(self.w.claim(0, "@alpha"))
        self.w.clock.t += 10
        self.n.add(sr(k1, "give", "@alpha"))
        self.assertEqual(self.n.state("@alpha")["owner"], k0.id)

    def test_web_names_cost_the_same_as_handles_of_the_same_length(self):
        k0 = self.w.keys[0].id
        for word in ("garden", "shop", "ab"):
            self.assertEqual(self.n.price(word, k0), self.n.price(names.NICK + word, k0), word)
            self.assertEqual(self.n.price(word, k0), price_of(word))
        self.assertEqual(nameprice.seconds("garden"), 10 ** 5)
        self.assertEqual(nameprice.seconds("shop"), 10 ** 6)
        self.assertEqual(nameprice.seconds("ab"), 10 ** 7)


class OneHandleWithConfirmers(unittest.TestCase):
    def setUp(self):
        self.w = ConfirmWorld()
        self.cs = [self.w.store() for _ in self.w.conf]
        self.alice, self.bob = SigningKey(), SigningKey()

    def confirmed_claim(self, key, name):
        # a claim chains onto the name's certified head (the node does the same, _names_new): after a «give» that is the give
        r = self.w.paid_claim(key, name, self.cs, prev=self.cs[0].head(name, certified_only=True))
        b = self.w.certify(self.cs, r)
        if b is None:
            return None
        full = self.w.fee(key, r, b, self.cs)
        self.assertIsNotNone(full, name)
        for st in self.cs:
            st.add_bundle(full)
        return r

    def test_a_second_handle_gets_no_vote_until_the_first_is_given_up(self):
        r_alpha = self.confirmed_claim(self.alice, "@alpha")
        self.assertIsNotNone(r_alpha)
        self.w.clk[0] += 5
        self.assertIsNone(self.confirmed_claim(self.alice, "@bravo"), "one @name per wallet: no vote for a second one")
        self.assertEqual([s["name"] for s in self.cs[0].owned_by(self.alice.id, nick=True)], ["@alpha"])
        # the wallet gives @alpha up (no fee), then @bravo passes
        self.w.clk[0] += 5
        g = self.w.record(self.alice, "give", "@alpha", names.rec_id(r_alpha))
        gb = self.w.certify(self.cs, g)
        self.assertIsNotNone(gb, "the owner may give the name up")
        for st in self.cs:
            st.add_bundle(gb)
        s = self.cs[0].state("@alpha")
        self.assertEqual((s["status"], s.get("given")), ("free", self.alice.id))
        self.w.clk[0] += 5
        self.assertIsNotNone(self.confirmed_claim(self.alice, "@bravo"))
        self.assertEqual([s["name"] for s in self.cs[0].owned_by(self.alice.id, nick=True)], ["@bravo"])
        self.assertEqual(self.cs[0].nick_of_wallet(self.alice.id), "@bravo")
        # @alpha is free for everybody now
        self.w.clk[0] += 5
        self.assertIsNotNone(self.confirmed_claim(self.bob, "@alpha"))
        self.assertEqual(self.cs[1].state("@alpha")["owner"], self.bob.id)

    def test_a_stranger_cannot_give_my_name_up(self):
        r = self.confirmed_claim(self.alice, "@alpha")
        self.w.clk[0] += 5
        self.assertIsNone(self.w.certify(self.cs, self.w.record(self.bob, "give", "@alpha", names.rec_id(r))))
        self.assertEqual(self.cs[0].state("@alpha")["owner"], self.alice.id)

    def test_web_names_have_no_limit_next_to_the_one_handle(self):
        self.assertIsNotNone(self.confirmed_claim(self.alice, "@bravo"))
        for word in ("shop", "blog", "garden", "tools", "music"):
            self.w.clk[0] += 5
            self.assertIsNotNone(self.confirmed_claim(self.alice, word), word)
        self.assertEqual(len(self.cs[0].owned_by(self.alice.id)), 5, "five web names")
        self.assertEqual([s["name"] for s in self.cs[0].owned_by(self.alice.id, nick=True)], ["@bravo"], "still one handle")
        self.assertEqual(self.cs[0].price("tools", self.alice.id), self.cs[0].price("@tools", self.alice.id))
        # one word, one owner across both forms: nobody else gets @shop while alice holds shop.byte
        self.w.clk[0] += 5
        self.assertIsNone(self.confirmed_claim(self.bob, "@shop"))
        self.assertEqual(self.cs[0].can_claim("@shop", self.bob.id), "This name is taken")


class NodeRenamesAndHoldsWebNames(unittest.TestCase):
    def test_rename_gives_the_free_name_up_web_names_stay_apart(self):
        from mesh.balance import create_genesis
        from mesh.node import Node
        from tests.test_address import make_config
        d = tempfile.mkdtemp()
        n = Node(make_config(d, "One", 18597))
        try:
            n.set_genesis(create_genesis("one-handle", [[n.account.id, 10 ** 9]]))
            wire(n)
            n.free_name_auto = True
            self.assertIsNotNone(n.names_free())
            free = n.names_free_name()
            self.assertEqual(n.names.state(free)["owner"], n.account.id)
            # a typed word or @word is the one handle; it replaces the free name
            c = n.names_check("chosen-one")
            self.assertEqual((c["ok"], c["name"], c["nick"], c["domain"], c["replaces"]), (True, "@chosen-one", True, False, free))
            self.assertEqual(n.names_check("@chosen-one")["replaces"], free)
            r = n.names_claim("@chosen-one")
            self.assertEqual(r["state"]["owner"], n.account.id)
            s = n.names.state(free)
            self.assertEqual((s["status"], s.get("given")), ("free", n.account.id), "the free name was given up with the rename")
            self.assertEqual([m["name"] for m in n.names_info()["nicks"]], ["@chosen-one"])
            self.assertIn("given up for @chosen-one", " ".join(e.get("text", "") for e in n.events[-5:]))
            # a typed word.byte is a web name of its own: any number, the same price, no handle replaced
            c = n.names_check("shop.byte")
            self.assertEqual((c["ok"], c["name"], c["nick"], c["domain"], c["replaces"]), (True, "shop", False, True, ""))
            self.assertEqual(c["price"], price_of("shop"))
            for word in ("shop.byte", "garden.byte", "music.byte"):
                n.names_claim(word)
            info = n.names_info()
            self.assertEqual(sorted(m["name"] for m in info["mine"]), ["garden", "music", "shop"])
            self.assertEqual([m["name"] for m in info["nicks"]], ["@chosen-one"], "web names leave the one handle alone")
            self.assertEqual(n.names.resolve("shop.byte")["owner"], n.account.id)
            # back to the free name for nothing: the chosen one is given up
            self.assertEqual(n.names_check(free)["replaces"], "@chosen-one")
            time.sleep(1.1)   # a record of the older form is told apart by its second: not the same second as the first free claim
            r = n.names_claim(free)
            self.assertEqual(r["price"], 0)
            self.assertEqual(n.names.state("@chosen-one")["status"], "free")
            self.assertEqual([m["name"] for m in n.names_info()["nicks"]], [free])
            self.assertEqual(sorted(m["name"] for m in n.names_info()["mine"]), ["garden", "music", "shop"])
            # a name the confirmers never certified (the free name, claimed before any stake) is given up in the older form
            # even while a committee exists: a chained give would never get a vote and hang in «pending» for ever (lab run 3)
            time.sleep(1.1)
            n._names_chained = lambda: True
            self.assertEqual(n.names.head(free, certified_only=True), "")
            self.assertEqual(n._give_other_nick("@again"), free)
            gives = [x["r"] for x in n.names.recs[free].values() if x["r"]["op"] == "give"]
            self.assertTrue(gives and all(not names.chained(g) for g in gives[-1:]), gives)
            self.assertEqual(n.names.state(free)["status"], "free")
            self.assertEqual([p for p in n.names.pending(n.account.id) if p["op"] == "give"], [], "nothing waits for a certificate")
        finally:
            n.running = False
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
