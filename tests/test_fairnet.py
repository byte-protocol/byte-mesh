"""The fair genesis entry (mesh/fairnet.py; owner 14.12.2026 20:29 «3. Januar bleiben wir», fair launch).

- The headline and the date are part of the network id: another headline is another network; the block cannot be
  changed afterwards (any edit fails the check).
- Nothing to anyone, also not to the rule account (task 85c1, BYTE like Bitcoin): a block with any allocation, the
  0.64/0.65 block with 21 YB on the rule account included, is refused; the cap of its rule (1.585 ZB since 0.125, 21 YB in old networks) is named in the block.
- File round trip and the command line; a node ledger loads it with circulation 0 and the cap of its rule.

python -X utf8 -m unittest discover -s tests -p test_fairnet.py
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from mesh import fairnet, reward, units
from mesh.balance import Ledger, Rejected, create_genesis
from mesh.crypto import SigningKey

HEAD = "Example headline of 3 January 2027"


class FairGenesis(unittest.TestCase):
    def test_headline_and_date_bind_the_network(self):
        g = fairnet.make(HEAD, seed=None, stake=None)
        fairnet.check(g)
        self.assertEqual(g["name"], f"BYTE | 2027-01-03T18:15:05Z | {HEAD} | lot:place | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node")   # place lot since 0.90 (task a2db), eight decimals since 0.118 (task 44bc), 2^80 units a round since 0.125 (task 0a10), bound commitment since 0.132 (task 3812)
        self.assertEqual(fairnet.make(HEAD)["name"], f"BYTE | 2027-01-03T18:15:05Z | {HEAD} | lot:place | seed:chip | stake:live | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node")   # seed from chip places since 0.108 (task 5194), live stake since 0.112 (task 4616), eight decimals since 0.118 (task 44bc), 2^80 since 0.125 (task 0a10), commit:node since 0.132 (task 3812)
        self.assertEqual(fairnet.make(HEAD, lot=None, seed=None, stake=None, decimals=None, supply=None, commit=None)["name"], f"BYTE | 2027-01-03T18:15:05Z | {HEAD}")
        self.assertEqual(g["start"], reward.START)
        self.assertEqual(g["headline"], HEAD)
        self.assertNotEqual(fairnet.make(HEAD, seed=None)["network"], g["network"])          # a new one-time key each time
        g2 = fairnet.make(HEAD + "!", seed=None)
        self.assertNotEqual(g2["network"], g["network"])
        for field, value in (("headline", HEAD + "!"), ("start", reward.START + 1), ("name", "BYTE | x | y"),
                             ("kind", "test"), ("units_per_byte", reward.UNITS_PER_BYTE + 1)):
            bad = dict(g, **{field: value})
            with self.assertRaises(Rejected, msg=field):
                fairnet.check(bad)
        with self.assertRaises(Rejected):
            fairnet.make("", seed=None)
        with self.assertRaises(Rejected):
            fairnet.make("a | b", seed=None)

    def test_command_line_cuts_the_main_network_rules(self):
        """0.111 (task 803e): `fairnet new` without flags carries payout:whole, lot:place AND seed:chip (before, --payout
        whole had to be remembered: a forgotten flag = another money rule, not repairable without a new block)."""
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "g.json")
            self.assertEqual(fairnet._main(["new", HEAD, "--out", out]), 0)
            g = fairnet.load(out)
            # committee:body: the default of every block cut since 0.180 (task 0d72, docs/REWARD.md §40)
            self.assertEqual(g["name"], f"BYTE | 2027-01-03T18:15:05Z | {HEAD} | payout:whole | lot:place | seed:chip | stake:live | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node | pay:traffic | fees:work | committee:body | price:fee")   # price:fee since 0.197 (task 0d96)
            self.assertTrue(fairnet.payout_whole(g) and fairnet.place_lot(g) and fairnet.seed_chip(g) and fairnet.stake_live(g) and fairnet.commit_node(g))
            self.assertEqual(fairnet._main(["new", HEAD, "--out", out, "--payout", "fold", "--lot", "none", "--seed", "all", "--stake", "forever",
                                            "--units", "2", "--supply", "legacy", "--commit", "net", "--committee", "seen", "--price", "wage"]), 0)
            self.assertEqual(fairnet.load(out)["name"], f"BYTE | 2027-01-03T18:15:05Z | {HEAD}")   # the lab rules, on purpose

    def test_units_tag_binds_eight_decimals_to_the_network(self):
        """Task 44bc (owner 25.12.2026 14:27): «units:8» in the name = 1 BYTE = 10^8 units; the block names its constants in
        its own unit, a block without the tag keeps 100 units per BYTE, the ledger of each follows its block, and a block
        that mixes the two (tag with legacy constants, or the other way round) is refused."""
        g8, g2 = fairnet.make(HEAD, seed=None, supply=None), fairnet.make(HEAD, seed=None, decimals=None, supply=None)   # the legacy issuance in both units
        self.assertEqual((fairnet.decimals(g8), fairnet.decimals(g2)), (8, 2))
        self.assertEqual((g8["units_per_byte"], g2["units_per_byte"]), (10 ** 8, 100))
        self.assertEqual((g8["max_supply"], g2["max_supply"]), (21 * 10 ** 24 * 10 ** 8, 21 * 10 ** 24 * 100))
        self.assertEqual((g8["round_reward"], g2["round_reward"]), (50 * 10 ** 18 * 10 ** 8, 50 * 10 ** 18 * 100))
        self.assertTrue(g8["name"].endswith(" | lot:place | stake:live | units:8 | commit:node") and g2["name"].endswith(" | lot:place | stake:live | commit:node"))
        self.assertNotEqual(g8["network"], g2["network"])   # the tag is in the network id
        fairnet.check(g8)
        fairnet.check(g2)
        for g, wrong in ((g8, 100), (g2, 10 ** 8)):
            bad = dict(g, units_per_byte=wrong)
            with self.assertRaises(Rejected):
                fairnet.check(bad)
        bad = dict(g8, name=g8["name"].replace(" | units:8", ""))   # tag dropped: the network id no longer matches
        with self.assertRaises(Rejected):
            fairnet.check(bad)
        k = SigningKey()
        Ledger(g2, k)
        self.assertEqual((units.UNITS_PER_BYTE, units.MIN_RECEIPT, reward.TOTAL), (100, 100, 21 * 10 ** 26))
        Ledger(g8, k)
        self.assertEqual((units.UNITS_PER_BYTE, units.MIN_RECEIPT, reward.TOTAL, reward.ERAS), (10 ** 8, 10 ** 8, 21 * 10 ** 32, 93))
        self.assertEqual(reward.emitted(reward.LAST_ROUND + 1), reward.TOTAL)   # exact to the unit under the new rule too
        # the power-of-two issuance (owner 25.12.2026 14:49-14:51, 23:29): its own tag, counted in eight decimals only;
        # the fine halving (eras of 30,000 rounds of 1000 s paying 16, 8, 4, 2 EB, then 1 EB for ever) is the default of every block since 0.133
        # (tasks 2b49 + 8990); 2^80 units a round was the default of 0.125-0.132 (task 0a10) and stays a valid tag
        gp = fairnet.make(HEAD, seed=None)
        self.assertTrue(gp["name"].endswith(" | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node"))
        self.assertEqual((fairnet.supply(gp), fairnet.supply(g8)), (units.SUPPLY_HALVING, units.SUPPLY_LEGACY))
        self.assertEqual((gp["round_reward"], gp["halving_rounds"], gp["tail_reward"], gp["round_s"], gp["max_supply"]),
                         (32 * 10 ** 26, 20_000, 10 ** 26, 1000, None))
        fairnet.check(gp)
        with self.assertRaises(Rejected):
            fairnet.make(HEAD, seed=None, decimals=None)   # 2^80 without units:8
        bad = dict(gp, name=gp["name"].replace(" | units:8", ""))
        with self.assertRaises(Rejected):
            fairnet.check(bad)
        for k2, v in (("round_reward", 2 ** 80), ("halving_rounds", 210_000), ("max_supply", 2 ** 16 * (2 ** 83 - 1)), ("round_s", 600), ("tail_reward", 1)):
            with self.assertRaises(Rejected):
                fairnet.check(dict(gp, **{k2: v}))
        Ledger(gp, k)
        self.assertEqual((units.SUPPLY, reward.ROUND_REWARD, reward.HALVING_ROUNDS, reward.TOTAL), (units.SUPPLY_HALVING, 32 * 10 ** 26, 20_000, None))
        # the rule of 0.125-0.132 (task 0a10): 2^80 units a round, 600-s rounds
        g80 = fairnet.make(HEAD, seed=None, supply="2^80")
        self.assertTrue(g80["name"].endswith(" | units:8 | supply:2^80/2^16 | commit:node"))
        self.assertEqual((fairnet.supply(g80), g80["round_reward"], g80["halving_rounds"], g80["max_supply"], g80["round_s"], "period_rounds" in g80),
                         (units.SUPPLY_2_80, 2 ** 80, 2 ** 16, 2 ** 16 * (2 ** 81 - 1), 600, False))
        fairnet.check(g80)
        # the 2^82 rule of 0.122-0.124 (task 44bc): its tag stays valid on request
        g82 = fairnet.make(HEAD, seed=None, supply="2^82")
        self.assertTrue(g82["name"].endswith(" | units:8 | supply:2^82/2^16 | commit:node"))
        self.assertEqual((fairnet.supply(g82), units.SUPPLY_POW2), (units.SUPPLY_2_82, units.SUPPLY_2_82))
        self.assertEqual((g82["round_reward"], g82["halving_rounds"], g82["max_supply"]), (2 ** 82, 2 ** 16, 2 ** 16 * (2 ** 83 - 1)))
        fairnet.check(g82)
        self.assertNotEqual(g82["network"], gp["network"])
        with self.assertRaises(Rejected):
            fairnet.make(HEAD, seed=None, decimals=None, supply="2^82")   # 2^82 without units:8
        with self.assertRaises(Rejected):
            fairnet.check(dict(g82, round_reward=2 ** 80, max_supply=gp["max_supply"]))   # the 2^80 constants under the 2^82 tag
        Ledger(g82, k)
        self.assertEqual((units.SUPPLY, reward.ROUND_REWARD, reward.TOTAL), (units.SUPPLY_2_82, 2 ** 82, g82["max_supply"]))
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "g.json")
            self.assertEqual(fairnet._main(["new", HEAD, "--out", out, "--units", "2", "--supply", "legacy"]), 0)
            self.assertEqual(fairnet.load(out)["units_per_byte"], 100)
            self.assertEqual(fairnet._main(["new", HEAD, "--out", out]), 0)   # the command line's default: all seven main-network tags
            g = fairnet.load(out)
            self.assertEqual((g["units_per_byte"], g["round_reward"], g["halving_rounds"]), (10 ** 8, 32 * 10 ** 26, 20_000))
            self.assertEqual(fairnet._main(["new", HEAD, "--out", out, "--supply", "2^80"]), 0)   # the rule of 0.125-0.132 on request
            self.assertEqual((fairnet.load(out)["round_reward"], fairnet.load(out)["round_s"]), (2 ** 80, 600))
            self.assertTrue(g["name"].endswith(" | payout:whole | lot:place | seed:chip | stake:live | units:8 | supply:halving:32EB/20000/1YB/1EB/1000s | commit:node | pay:traffic | fees:work | committee:body | price:fee"))   # price:fee since 0.197 (task 0d96)
            for flag in ("2^82", "pow2"):   # the rule of 0.122-0.124 on request (both spellings)
                self.assertEqual(fairnet._main(["new", HEAD, "--out", out, "--supply", flag]), 0)
                self.assertTrue(fairnet.load(out)["name"].endswith(" | units:8 | supply:2^82/2^16 | commit:node | pay:traffic | fees:work | committee:body | price:fee"))
                self.assertEqual(fairnet.load(out)["round_reward"], 2 ** 82)

    def test_nothing_to_anyone(self):
        g = fairnet.make(HEAD, seed=None)
        T = reward.TOTAL or 10 ** 32   # a rule without an upper bound (fine halving): any pot of a made-up size is refused all the same
        self.assertEqual(g["allocation"], [])
        self.assertEqual(g["max_supply"], reward.TOTAL)
        founder = SigningKey().id
        for alloc in ([[reward.RULE_ACCOUNT, T], [founder, 1]],
                      [[reward.RULE_ACCOUNT, T]],          # the pot of 0.64/0.65
                      [[reward.RULE_ACCOUNT, T - 1]],
                      [[founder, T]],
                      [[founder, 1]]):
            bad = create_genesis(g["name"], alloc)
            bad.update({k: g[k] for k in ("kind", "headline", "start", "thanks", "max_supply", "units_per_byte",
                                          "round_s", "round_reward", "halving_rounds")})
            with self.assertRaises(Rejected, msg=str(alloc)):
                fairnet.check(bad)
        with self.assertRaises(Rejected):                               # another cap than this node's rule
            fairnet.check(dict(g, max_supply=(reward.TOTAL or 10 ** 32) * 2))

    def test_ledger_loads_it(self):
        g = fairnet.make(HEAD, seed=None)
        me = SigningKey()
        L = Ledger(g, me, bindings={})
        self.assertEqual(L.balance(reward.RULE_ACCOUNT), 0)
        self.assertEqual(L.balance(me.id), 0)
        self.assertEqual(L.total_supply(), 0)
        self.assertEqual(L.max_supply(), reward.TOTAL)
        with self.assertRaises(Rejected):
            L.pay(SigningKey().id, 1)                                                # nobody starts with credit

    def test_file_and_cli(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "fair_genesis.json")
            r = subprocess.run([sys.executable, "-X", "utf8", "-m", "mesh.fairnet", "new", HEAD, "--out", path,
                                "--start", "2027-01-03T18:15:05Z"], capture_output=True, text=True,
                               cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("fair genesis", r.stdout)
            g = fairnet.load(path)
            self.assertEqual(g["headline"], HEAD)
            self.assertEqual(g["start"], reward.START)
            r = subprocess.run([sys.executable, "-X", "utf8", "-m", "mesh.fairnet", "check", path],
                               capture_output=True, text=True,
                               cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(reward.RULE_ACCOUNT, r.stdout)
            # an edited file fails
            with open(path, encoding="utf-8") as f:
                raw = json.load(f)
            raw["headline"] = "Edited"
            with open(path, "w", encoding="utf-8") as f:
                json.dump(raw, f)
            with self.assertRaises(Rejected):
                fairnet.load(path)


if __name__ == "__main__":
    unittest.main()
