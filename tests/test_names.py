"""BYTE Names: claim, resolve, move, renew, expiry, and the attacks (squatting, double claim, forgery, look-alikes, fees).

python -m unittest tests.test_names -v
"""
import copy
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import contacts, nameprice, names as N, reward  # noqa: E402
from mesh.balance import Ledger, create_genesis, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_address import make_config  # noqa: E402

T0 = 1_800_000_000
WAGE = 100            # the test network's daily wage of one relay place: 1 BYTE (100 units); a name costs 10^5 / 10^6 / 10^7 s of it
                      # (6+ / 4-5 / 1-3 letters, owner 1.1.2027 15:53): 115 / 1,157 / 11,574 units here (nameprice.of_wage)
ROUND = 10_000        # the reward round the test network stands in


def wage_fn(r0, r1):
    return WAGE * 3 * (r1 - r0) // nameprice.DAY_ROUNDS, 3


def price_of(name):
    """What a name costs here: seconds of wage by length x WAGE per day (mesh/nameprice.py of_wage)."""
    return nameprice.of_wage(WAGE, N.label(name))


def wire(node):
    """Real test nodes without reward rounds read the test wage (mesh/nameprice.py takes it from the node's receipts)."""
    node.names.wage_fn, node.names.round_fn = wage_fn, (lambda t: ROUND)
    return node


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


CLOCK = Clock()


def sr(account, op, name, **kw):
    """sign_record with the test clock as the record time."""
    kw.setdefault("t", CLOCK.t)
    return N.sign_record(account, op, name, **kw)


class World:
    """One shared ledger (test coins), several wallets, one Names instance per 'node' with its own clock."""

    def __init__(self, n=4, coins=100_000):
        self.keys = [SigningKey() for _ in range(n)]
        self.g = create_genesis("names-test", [[k.id, coins] for k in self.keys])
        self.clock = CLOCK
        CLOCK.t = T0
        self.ledgers = [Ledger(self.g, k) for k in self.keys]

    def names(self, i=0, clock=None):
        led = self.ledgers[i]

        def check(q):
            old = led.redeemed.get(f"{q['from']}:{q['counter']}")
            if old is not None:
                return old["sig"] == q["sig"]
            led.absorb_list([q])
            old = led.redeemed.get(f"{q['from']}:{q['counter']}")
            return old is not None and old["sig"] == q["sig"]
        return N.Names(None, lambda: self.g["network"], check, clock or self.clock, wage_fn=wage_fn, round_fn=lambda t: ROUND)

    def claim(self, i, name, t=None, pay=None):
        k = self.keys[i]
        fee = self.ledgers[i].pay(N.FEE_TO, pay or price_of(name))
        return sr(k, "claim", name, fee=fee, t=t or self.clock.t)


class Basics(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.n = self.w.names()

    def test_claim_and_resolve(self):
        a = self.w.keys[0]
        self.assertEqual(self.n.add(self.w.claim(0, "daniel")), "new")
        s = self.n.state("daniel")
        self.assertEqual((s["status"], s["owner"]), ("active", a.id))
        self.n.add(sr(a, "set", "daniel", seq=1, entries={
            "": [{"kind": "service", "value": "blog.ab12cd34.byte"}],
            "shop": [{"kind": "content", "value": "ab" * 16}], "*": [{"kind": "node", "value": "cd" * 32}]}))
        r = self.n.resolve("daniel.byte")
        self.assertEqual(r["targets"][0]["value"], "blog.ab12cd34.byte")
        self.assertEqual(self.n.resolve("shop.daniel.byte")["targets"][0]["kind"], "content")
        self.assertEqual(self.n.resolve("anything.daniel.byte")["targets"][0]["kind"], "node")   # subdomains: free for the daniel
        self.assertEqual(self.n.resolve("nobody.byte")["status"], "free")

    def test_fee_goes_to_relay_pot(self):
        """owner 15.12.2026 16:53: the fee goes to nobody, into the rule account without a key (the round reward's pot)."""
        before = self.w.ledgers[0].balance()
        r = self.w.claim(0, "zurueck")
        self.assertEqual(self.n.add(r), "new")
        self.assertEqual(before - self.w.ledgers[0].balance(), price_of("zurueck"))   # 7 letters: 10^5 s of relay wage
        self.assertEqual(self.w.ledgers[0].outgoing.get(N.FEE_TO), None)
        self.assertEqual(r["fee"]["to"], N.FEE_TO)          # signed receipt names the relay pot
        self.assertEqual(len(N.FEE_TO), 64)
        self.assertEqual(N.FEE_TO, reward.RULE_ACCOUNT)                 # the rule account: no key exists
        log = self.n.fee_log()
        self.assertEqual((log["to"], log["count"], log["total"]), (N.FEE_TO, 1, price_of("zurueck")))
        self.assertEqual(log["latest"][0]["name"], "zurueck")
        # the old burn address and any other payee are refused
        for to in ("00" * 32, N.GENESIS_ACCOUNT, self.w.keys[2].id):
            q = sign_receipt(self.w.keys[0], self.w.g["network"], to, 500, 91)
            self.assertEqual(self.n.add(sr(self.w.keys[0], "claim", "umweg", fee=q)), "invalid:fee")

    def test_move_between_devices(self):
        """Entries are signed by the wallet, not by a device: the same wallet key on another device changes the target."""
        a = self.w.keys[0]
        self.n.add(self.w.claim(0, "wandern"))
        self.n.add(sr(a, "set", "wandern", seq=1, entries={"": [{"kind": "node", "value": "11" * 32}]}))
        other_device = SigningKey(a.raw())           # same account key on the second device
        self.w.clock.t += 3600
        self.n.add(sr(other_device, "set", "wandern", seq=2, entries={"": [{"kind": "node", "value": "22" * 32}]}))
        self.assertEqual(self.n.resolve("wandern.byte")["targets"][0]["value"], "22" * 32)
        # an older record arriving late does not undo the move
        old = sr(a, "set", "wandern", seq=1, entries={"": [{"kind": "node", "value": "11" * 32}]}, t=T0 + 5)
        self.n.add(old)
        self.assertEqual(self.n.resolve("wandern.byte")["targets"][0]["value"], "22" * 32)

    def test_transfer(self):
        a, b = self.w.keys[0], self.w.keys[1]
        self.n.add(self.w.claim(0, "verkauft"))
        self.n.add(sr(a, "set", "verkauft", seq=1, entries={"": [{"kind": "node", "value": "11" * 32}]}))
        self.assertEqual(self.n.add(sr(a, "transfer", "verkauft", to=b.id)), "new")
        s = self.n.state("verkauft")
        self.assertEqual(s["owner"], b.id)
        self.assertEqual(s["entries"], {})            # the new owner starts clean
        self.n.add(sr(a, "set", "verkauft", seq=9, entries={"": [{"kind": "node", "value": "33" * 32}]}))
        self.assertEqual(self.n.state("verkauft")["entries"], {})     # the old owner has no say any more

    def test_renew_expiry_grace(self):
        a = self.w.keys[0]
        self.n.add(self.w.claim(0, "dauer"))
        self.w.clock.t = T0 + N.YEAR + 5 * N.DAY
        self.assertEqual(self.n.state("dauer")["status"], "grace")
        # in the grace period nobody else can take it
        self.assertEqual(self.n.can_claim("dauer", self.w.keys[1].id), "This name is taken")
        self.assertEqual(self.n.price("dauer", a.id), price_of("dauer"), "five letters: 10^6 s of relay wage")
        fee = self.w.ledgers[0].pay(N.FEE_TO, self.n.price("dauer", a.id))
        self.n.add(sr(a, "renew", "dauer", fee=fee))
        s = self.n.state("dauer")
        self.assertEqual(s["status"], "active")
        self.assertEqual(s["expires"], self.w.clock.t + N.YEAR)   # one year from this payment (owner 16.12.2026 15:33)

    def test_lapse_frees_name(self):
        self.n.add(self.w.claim(0, "kurz-weg"))
        self.w.clock.t = T0 + N.YEAR + N.GRACE + N.DAY
        self.assertEqual(self.n.state("kurz-weg")["status"], "free")
        self.assertIsNone(self.n.can_claim("kurz-weg", self.w.keys[1].id))
        self.assertEqual(self.n.add(self.w.claim(1, "kurz-weg")), "new")
        self.assertEqual(self.n.state("kurz-weg")["owner"], self.w.keys[1].id)

    def test_resolve_alias_and_proof_offline(self):
        a = self.w.keys[0]
        self.n.add(self.w.claim(0, "haupt"))
        self.n.add(sr(a, "set", "haupt", seq=1, entries={"": [{"kind": "node", "value": "44" * 32}]}))
        proof = self.n.resolve("haupt.byte")["proof"]
        third = N.verify_proof(proof, self.w.g["network"], now=T0 + 10)        # no ledger, no network
        self.assertEqual(third.resolve("haupt.byte")["targets"][0]["value"], "44" * 32)
        bad = copy.deepcopy(proof)
        bad[-1]["entries"][""][0]["value"] = "55" * 32                           # a neighbor changes the target
        self.assertEqual(N.verify_proof(bad, self.w.g["network"], now=T0 + 10).resolve("haupt.byte")["status"], "no-entry")


class Aliases(unittest.TestCase):
    def test_search_shows_names(self):
        w = World(); n = w.names(); a = w.keys[0]
        n.add(w.claim(0, "gartenblog"))
        n.add(sr(a, "set", "gartenblog", seq=1, entries={"": [{"kind": "service", "value": "blog.ab12cd34.byte"}],
                                                          "foto": [{"kind": "service", "value": "foto.ab12cd34.byte"}]}))
        al = n.aliases()
        self.assertEqual(al["blog.ab12cd34.byte"], "gartenblog.byte")
        self.assertEqual(al["foto.ab12cd34.byte"], "foto.gartenblog.byte")
        w.clock.t = T0 + N.YEAR + N.GRACE + N.DAY              # lapsed names disappear from the list
        self.assertEqual(n.aliases(), {})


class Attacks(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.n = self.w.names()

    def test_double_claim_first_wins(self):
        self.n.add(self.w.claim(0, "beliebt", t=T0))
        self.w.clock.t = T0 + 30
        self.n.add(self.w.claim(1, "beliebt", t=T0 + 30))
        self.assertEqual(self.n.state("beliebt")["owner"], self.w.keys[0].id)

    def test_backdating_does_not_win(self):
        """B claims later but writes an older time into the record: arrival time counts, A keeps the name."""
        self.n.add(self.w.claim(0, "frueh", t=T0))
        self.w.clock.t = T0 + 3600
        self.n.add(self.w.claim(1, "frueh", t=T0 - 86400))
        self.assertEqual(self.n.state("frueh")["owner"], self.w.keys[0].id)

    def test_future_record_refused(self):
        r = self.w.claim(1, "zukunft", t=T0 + 86400)
        self.assertEqual(self.n.add(r), "invalid:future")

    def test_same_order_on_every_node(self):
        """Two nodes that heard the same records in a different order agree on the owner."""
        n2 = self.w.names(1)
        a, b = self.w.claim(0, "gleich", t=T0), self.w.claim(1, "gleich", t=T0 + 20)
        self.w.clock.t = T0 + 30
        self.n.add(a); self.n.add(b)
        n2.add(b); n2.add(a)
        self.assertEqual(self.n.state("gleich")["owner"], n2.state("gleich")["owner"])

    def test_forged_signature(self):
        r = self.w.claim(0, "echt")
        r["owner"] = self.w.keys[1].id                       # claim it for somebody else
        self.assertTrue(self.n.add(r).startswith("invalid"))
        r = self.w.claim(0, "echt2")
        r["t"] += 1                                          # change after signing
        self.assertEqual(self.n.add(r), "invalid:signature")

    def test_set_by_stranger_ignored(self):
        self.n.add(self.w.claim(0, "meins"))
        evil = sr(self.w.keys[1], "set", "meins", seq=1, entries={"": [{"kind": "node", "value": "66" * 32}]})
        self.n.add(evil)
        self.assertEqual(self.n.resolve("meins.byte")["status"], "no-entry")

    def test_fee_attacks(self):
        k = self.w.keys[1]
        # too cheap
        r = sr(k, "claim", "billig", fee=self.w.ledgers[1].pay(N.FEE_TO, 100), t=T0)
        self.assertEqual(self.n.add(self.w.claim(1, "abc", pay=100)), "invalid:fee")      # 3 letters cost 10^7 s: 11,574 units
        # fee paid to somebody else, not to the rule account
        q = sign_receipt(k, self.w.g["network"], self.w.keys[2].id, 5000, 77)
        self.assertEqual(self.n.add(sr(k, "claim", "umgeleitet", fee=q)), "invalid:fee")
        # fee of another wallet
        q = self.w.ledgers[2].pay(N.FEE_TO, 500)
        self.assertEqual(self.n.add(sr(k, "claim", "geklaut", fee=q)), "invalid:fee")
        # fee from an account with no coins (made-up receipt)
        poor = SigningKey()
        q = sign_receipt(poor, self.w.g["network"], N.FEE_TO, 10000, 0)
        self.assertEqual(self.n.add(sr(poor, "claim", "gratis", fee=q)), "invalid:fee")
        self.assertEqual(r["name"], "billig")

    def test_fee_reuse(self):
        r1 = self.w.claim(0, "erstens")
        self.n.add(r1)
        r2 = sr(self.w.keys[0], "claim", "zweitens", fee=r1["fee"])
        self.assertEqual(self.n.add(r2), "invalid:fee-reused")

    def test_lookalikes_and_rules(self):
        for bad in ("m\u00fcnchen", "xn--mnchen-3ya", "-abc", "abc-", "AbC", "a" * 33, "аpple", "ab--cd", "dead" + "beef", "my name", ""):
            self.assertIsNotNone(N.check_name(bad), bad)
        for short in ("ab", "a", "@x"):   # 1-3 characters exist and cost 10^7 s of relay wage (owner 16.12.2026 15:33 / 1.1.2027 15:53)
            self.assertIsNone(N.check_name(short), short)
            self.assertEqual(N.price_seconds(short), nameprice.SECONDS_SHORT)
        for res in ("byte", "search", "genesis", "wallet"):
            self.assertEqual(N.check_name(res), "This name is reserved")
        self.assertIsNone(N.check_name("mein-name"))
        # rn / m and l / 1 / I
        self.n.add(self.w.claim(0, "modern"))
        self.assertIn("Too similar", self.n.can_claim("rnodern", self.w.keys[1].id))
        self.n.add(self.w.claim(0, "hello"))
        self.assertIn("Too similar", self.n.can_claim("he1lo", self.w.keys[1].id))
        self.assertIn("Too similar", self.n.can_claim("he-llo", self.w.keys[1].id))
        # a look-alike record that bypasses the check is void in the fold on every node
        self.w.clock.t += 10
        self.n.add(self.w.claim(1, "rnodern"))
        self.assertEqual(self.n.state("rnodern")["status"], "free")
        self.assertEqual(self.n.state("modern")["owner"], self.w.keys[0].id)

    def test_mass_registration_costs_the_same_per_name_no_cap(self):
        """No cap per wallet and no ladder (owner 15.12.2026 17:15, 16.12. 15:33): the 15th name costs what the first did,
        every one is owned; the price (a relay day per name and year, for ever) is the only brake on hoarding."""
        prices = []
        for i in range(15):
            nm = f"massen-{chr(97 + i)}x"
            prices.append(self.n.price(nm, self.w.keys[0].id))
            self.assertIsNone(self.n.can_claim(nm, self.w.keys[0].id), nm)
            self.n.add(self.w.claim(0, nm))
            self.w.clock.t += 1
        self.assertEqual(set(prices), {price_of("massen-00")})
        self.assertIsNone(self.n.can_claim("massen-zz", self.w.keys[0].id))
        self.assertEqual(len(self.n.owned_by(self.w.keys[0].id)), 15)

    def test_bad_entries(self):
        a = self.w.keys[0]
        self.n.add(self.w.claim(0, "ziele"))
        for ent in ({"": [{"kind": "script", "value": "x"}]}, {"": [{"kind": "node", "value": "zz"}]},
                    {"\u00dc": [{"kind": "node", "value": "11" * 32}]}, {}, {"": []}, {"a..b": [{"kind": "node", "value": "11" * 32}]}):
            self.assertEqual(self.n.add(sr(a, "set", "ziele", seq=1, entries=ent)), "invalid:entries", ent)

    def test_suggestions_are_valid_and_free(self):
        self.n.add(self.w.claim(0, "kaffee"))
        for s in self.n.suggest("kaffee", self.w.keys[1].id):
            self.assertIsNone(self.n.can_claim(s, self.w.keys[1].id))


class Nicknames(unittest.TestCase):
    """@hanspeter: a person's handle in its own space (owner 12.12.2026): fee to the Team account, short ones cost more,
    apart from domains, own limit, reserved words, look-alikes, search by what friends type."""

    def setUp(self):
        self.w = World()
        self.n = self.w.names()

    def test_claim_points_to_the_wallet_and_costs_like_a_domain(self):
        a = self.w.keys[0]
        before = self.w.ledgers[0].balance()
        r = self.w.claim(0, "@hanspeter")
        self.assertEqual(self.n.add(r), "new")
        self.assertEqual(before - self.w.ledgers[0].balance(), price_of("@hanspeter"))   # 9 letters: 10^5 s of relay wage
        self.assertEqual(r["fee"]["to"], N.FEE_TO)
        self.assertEqual(self.n.resolve("@Hans-Peter")["status"], "free")   # the hyphen form is another handle (too similar to claim)
        res = self.n.resolve("@HansPeter")                                 # friends type it any way
        self.assertEqual((res["status"], res["name"], res["owner"]), ("active", "@hanspeter", a.id))
        self.assertEqual(res["targets"], [{"kind": "wallet", "value": a.id}])    # no entries yet: the wallet itself
        self.assertEqual(N.display("@hanspeter"), "@hanspeter")
        self.assertEqual(N.display("hanspeter"), "hanspeter.byte")
        self.assertEqual(self.n.fee_log()["latest"][0]["name"], "@hanspeter")

    def test_short_handles_cost_more_and_the_second_one_costs_the_same(self):
        """Seconds of relay wage by length (owner 1.1.2027 15:53): 1-3 letters 10^7 s, 4-5 10^6 s, 6+ 10^5 s; no ladder."""
        self.assertEqual((N.price_seconds("@abc"), N.price_seconds("@abcd"), N.price_seconds("@abcde"), N.price_seconds("@abcdef")),
                         (10 ** 7, 10 ** 6, 10 ** 6, 10 ** 5))
        a = self.w.keys[0].id
        self.assertEqual(self.n.price("@abc", a), price_of("@abc"))
        self.assertEqual(nameprice.of_wage(86_400, "abc"), 100 * nameprice.of_wage(86_400, "abcdef"), "ten times ten: a 3-letter name costs 100 six-letter names")
        self.n.add(self.w.claim(0, "@hanspeter"))
        self.assertEqual(self.n.price("@abc", a), price_of("@abc"))          # a handle already held changes nothing
        self.assertEqual(self.n.price("abc", a), price_of("@abc"))           # the same for a domain
        self.assertEqual(self.n.price("@abcd", a), price_of("@abcd"))
        # a receipt below the price is refused
        cheap = self.w.claim(0, "@abc", pay=price_of("@abc") - 1)
        self.assertEqual(self.n.add(cheap), "invalid:fee")

    def test_one_name_for_contact_and_site(self):
        """One name (owner 15.12.2026): @hanspeter is the contact address and hanspeter.byte its web site."""
        a = self.w.keys[0]
        self.n.add(self.w.claim(0, "@hanspeter"))
        self.assertEqual(self.n.can_claim("hanspeter", self.w.keys[1].id), "This name is taken")   # no second owner of the word
        self.assertEqual(self.n.can_claim("hans-peter", self.w.keys[1].id), "Too similar to the existing name @hanspeter")
        self.assertEqual(self.n.resolve("hanspeter.byte")["status"], "no-entry")                     # no site yet
        self.assertEqual(self.n.resolve("hanspeter.byte")["owner"], a.id)
        site = "ab" * 16
        ent = {"": [{"kind": "wallet", "value": a.id}, {"kind": "content", "value": site}]}
        self.assertEqual(self.n.add(sr(a, "set", "@hanspeter", seq=1, entries=ent)), "new")
        res = self.n.resolve("hanspeter.byte")
        self.assertEqual((res["status"], res["targets"], res["handle"]), ("active", [{"kind": "content", "value": site}], "@hanspeter"))
        self.assertEqual(self.n.resolve("blog.hanspeter.byte")["status"], "no-entry")              # a name has no sub levels
        self.assertEqual(self.n.resolve("@hanspeter")["owner"], a.id)
        self.assertEqual(self.n.aliases(), {site: "hanspeter.byte"})
        # a record that bypasses the check is void on every node: the earlier holder of the word wins
        self.w.clock.t += 60
        self.assertEqual(self.n.add(self.w.claim(1, "hanspeter")), "new")
        self.assertEqual(self.n.state("hanspeter")["status"], "free")
        self.assertEqual(self.n.resolve("hanspeter.byte")["owner"], a.id)

    def test_older_domain_of_the_same_owner_comes_first(self):
        a = self.w.keys[0]
        self.n.add(self.w.claim(0, "gartenwelt"))
        self.n.add(sr(a, "set", "gartenwelt", seq=1, entries={"": [{"kind": "content", "value": "cd" * 16}]}))
        self.assertIsNone(self.n.can_claim("@gartenwelt", a.id))                                 # same owner may take the handle
        self.assertEqual(self.n.can_claim("@gartenwelt", self.w.keys[1].id), "This name is taken")
        self.w.clock.t += 60
        self.n.add(self.w.claim(0, "@gartenwelt"))
        self.assertEqual(self.n.resolve("gartenwelt.byte")["targets"], [{"kind": "content", "value": "cd" * 16}])

    def test_main_name(self):
        a = self.w.keys[0]
        dev = "ab" * 32
        ent = {"": [{"kind": "wallet", "value": a.id}, {"kind": "node", "value": dev}]}
        self.n.add(self.w.claim(0, "@testname"))
        self.n.add(sr(a, "set", "@testname", seq=1, entries=ent))
        self.w.clock.t += 60
        self.n.add(self.w.claim(0, "@jesusname", pay=200))
        self.n.add(sr(a, "set", "@jesusname", seq=1, entries=ent))
        self.assertEqual((self.n.nick_of_wallet(a.id), self.n.nick_of_device(dev)), ("@testname", "@testname"))   # oldest
        self.w.clock.t += 60
        self.n.add(sr(a, "set", "@jesusname", seq=2, entries=ent, main=True))
        self.assertEqual((self.n.nick_of_wallet(a.id), self.n.nick_of_device(dev)), ("@jesusname", "@jesusname"))
        self.w.clock.t += 60   # a site on the other name does not move the main name
        self.n.add(sr(a, "set", "@testname", seq=2, entries={"": ent[""] + [{"kind": "content", "value": "ef" * 16}]}))
        self.assertEqual(self.n.nick_of_wallet(a.id), "@jesusname")
        self.w.clock.t += 60
        self.n.add(sr(a, "set", "@testname", seq=3, entries=ent, main=True))
        self.assertEqual(self.n.nick_of_device(dev), "@testname")

    def test_reserved_and_imitation(self):
        for bad in ("@team", "@admin", "@byte", "@everyone", "@support", "@official", "@mod", "@byte-team"):
            self.assertEqual(self.n.can_claim(bad, self.w.keys[0].id), "This name is reserved", bad)
        self.assertIsNone(self.n.can_claim("@ab", self.w.keys[0].id), "two letters exist, they cost 10^7 s of relay wage")
        self.assertEqual(self.n.price("@ab", self.w.keys[0].id), price_of("@ab"))
        self.assertEqual(self.n.can_claim("@Hans", self.w.keys[0].id), "Use lower case letters")
        self.assertEqual(self.n.can_claim("@hans_peter", self.w.keys[0].id), "Only a-z, 0-9 and a hyphen inside; no other characters")
        self.n.add(self.w.claim(0, "@holger"))
        self.assertEqual(self.n.can_claim("@h0lger", self.w.keys[1].id), "Too similar to the existing name @holger")
        self.n.add(self.w.claim(0, "@hanspeter"))
        self.assertEqual(self.n.can_claim("@hans-peter", self.w.keys[1].id), "Too similar to the existing name @hanspeter")
        # a record that bypasses the check is void on every node (claimed later: the earlier handle wins)
        self.w.clock.t += 60
        self.assertEqual(self.n.add(self.w.claim(1, "@h0lger")), "new")
        self.assertEqual(self.n.state("@h0lger")["status"], "free")
        self.assertEqual(self.n.add(self.w.claim(1, "@team")), "invalid:name")

    def test_one_handle_per_wallet_any_number_of_web_names(self):
        """owner 1.1.2027 16:38 (replaces «3 per wallet» of 12.12. and «as many as paid for» of 16.12.): one @name, a rename
        gives the old one up (op «give»); web names (word.byte) without a cap."""
        a = self.w.keys[0].id
        self.assertEqual(self.n.add(self.w.claim(0, "@eins-eins")), "new")
        for h in ("zwei-zwei", "drei-drei", "vier-vier"):
            self.w.clock.t += 60
            self.assertIsNone(self.n.can_claim(h, a), "no cap on web names")
            self.assertEqual(self.n.add(self.w.claim(0, h)), "new")
        self.assertEqual([x["name"] for x in self.n.owned_by(a)], ["drei-drei", "vier-vier", "zwei-zwei"])
        self.assertEqual([x["name"] for x in self.n.owned_by(a, nick=True)], ["@eins-eins"])
        self.assertEqual(self.n.other_nick(a, "@fuenf-fuenf"), "@eins-eins", "a second handle is a rename: @eins-eins is given up")
        self.w.clock.t += 60
        self.assertEqual(self.n.add(sr(self.w.keys[0], "give", "@eins-eins")), "new")
        self.assertEqual(self.n.add(self.w.claim(0, "@fuenf-fuenf")), "new")
        self.assertEqual([x["name"] for x in self.n.owned_by(a, nick=True)], ["@fuenf-fuenf"])
        self.assertEqual(self.n.state("@eins-eins")["status"], "free")
        self.assertEqual(self.n.nick_of_wallet(a), "@fuenf-fuenf")

    def test_entries_only_wallet_and_devices(self):
        a = self.w.keys[0]
        self.n.add(self.w.claim(0, "@hanspeter"))
        dev = "ab" * 32
        self.assertEqual(self.n.add(sr(a, "set", "@hanspeter", seq=1, entries={"": [{"kind": "wallet", "value": a.id}, {"kind": "node", "value": dev}]})), "new")
        self.assertEqual(self.n.resolve("@hanspeter")["targets"][1], {"kind": "node", "value": dev})
        self.assertEqual(self.n.nick_of_device(dev), "@hanspeter")
        self.assertEqual(self.n.nick_of_device("cd" * 32), "")
        self.assertEqual(self.n.add(sr(a, "set", "@hanspeter", seq=2, entries={"": [{"kind": "name", "value": "shop.byte"}]})), "invalid:entries")
        two = {"": [{"kind": "content", "value": "ab" * 16}, {"kind": "service", "value": "blog.ab12cd34.byte"}]}
        self.assertEqual(self.n.add(sr(a, "set", "@hanspeter", seq=2, entries=two)), "invalid:entries")      # one site at most
        self.assertEqual(self.n.add(sr(a, "set", "@hanspeter", seq=2, entries={"shop": [{"kind": "wallet", "value": a.id}]})), "invalid:entries")
        self.assertEqual(self.n.resolve("shop.hanspeter.byte")["status"], "no-entry")   # the word is taken, no sub levels

    def test_search_by_what_friends_type(self):
        a, b = self.w.keys[0], self.w.keys[1]
        self.n.add(self.w.claim(0, "@hanspeter"))
        self.w.clock.t += 60
        self.n.add(self.w.claim(1, "@hans-ueli"))
        self.n.add(self.w.claim(1, "@holger", pay=200))
        self.assertEqual([h["name"] for h in self.n.search_nicks("Hans-Peter")], ["@hanspeter"])
        self.assertEqual([h["name"] for h in self.n.search_nicks("hans peter")], ["@hanspeter"])
        self.assertEqual([h["name"] for h in self.n.search_nicks("@HansPeter")], ["@hanspeter"])
        self.assertEqual([h["name"] for h in self.n.search_nicks("hans")], ["@hanspeter", "@hans-ueli"])   # oldest first
        self.assertEqual([h["name"] for h in self.n.search_nicks("peter")], ["@hanspeter"])
        self.assertEqual([h["name"] for h in self.n.search_nicks("h0lger")], ["@holger"])
        self.assertEqual(self.n.search_nicks("h0lger")[0]["match"], "look-alike")
        hit = self.n.search_nicks("hanspeter")[0]
        self.assertEqual((hit["owner"], hit["targets"][0]["value"], hit["match"]), (a.id, a.id, "exact"))
        self.assertEqual(self.n.search_nicks("x"), [])
        self.assertEqual(self.n.search_nicks("nobody-here"), [])
        self.assertEqual(self.n.search_nicks("hanspeter", now=T0 + N.YEAR + N.GRACE + 1), [])    # lapsed handles vanish
        self.assertEqual(b.id, self.n.state("@holger")["owner"])

    def test_renew_expiry_and_fee_reuse(self):
        a = self.w.keys[0]
        self.n.add(self.w.claim(0, "@hanspeter"))
        self.w.clock.t += 100 * N.DAY
        fee = self.w.ledgers[0].pay(N.FEE_TO, price_of("@hanspeter"))
        self.assertEqual(self.n.add(sr(a, "renew", "@hanspeter", fee=fee)), "new")
        paid = self.w.clock.t
        self.assertEqual(self.n.state("@hanspeter")["expires"], paid + N.YEAR, "one year from the renewal")
        self.assertEqual(self.n.add(sr(a, "claim", "hanspeter", fee=fee)), "invalid:fee-reused")   # one receipt, one record
        self.assertEqual(self.n.state("@hanspeter", paid + N.YEAR + 1)["status"], "grace")
        self.assertEqual(self.n.state("@hanspeter", paid + N.YEAR + N.GRACE + 1)["status"], "free")
        self.assertEqual(self.n.suggest("@hanspeter", self.w.keys[1].id)[:2], ["@hanspeter-ch", "@its-hanspeter"])
        self.assertEqual(N.parse("@Hans Peter"), ("@hans-peter", ""))
        self.assertIsNone(N.parse("@!!"))


class Network(unittest.TestCase):
    """Three real nodes in a line: A claims, C (not a neighbor of A) resolves through B; a squatter loses."""

    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        a = make_config(o, "A", 18790, connect=[{"host": "127.0.0.1", "port": 18771, "kind": "wifi"}])
        b = make_config(o, "B", 18791, listen=[{"host": "127.0.0.1", "port": 18771, "kind": "wifi"},
                                              {"host": "127.0.0.1", "port": 18772, "kind": "wifi"}])
        c = make_config(o, "C", 18792, connect=[{"host": "127.0.0.1", "port": 18772, "kind": "wifi"}])
        cls.k = {n: wire(Node(p)) for n, p in (("A", a), ("B", b), ("C", c))}
        g = create_genesis("names-net", [[x.account.id, 10 * contacts.DEFAULT_FEE] for x in cls.k.values()])   # units: ten friend requests at the default price each
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        t0 = time.time()
        while time.time() - t0 < 20 and not (len(cls.k["B"].links) == 2 and len(cls.k["A"].links) == 1):
            time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def wait(self, cond, secs=10):
        t0 = time.time()
        while time.time() - t0 < secs:
            if cond():
                return True
            time.sleep(0.2)
        return False

    def test_claim_spreads_and_resolves(self):
        """One name (15.12.2026): a claim of «netzwerk» is the name @netzwerk, its site opens at netzwerk.byte everywhere."""
        A, B, C = self.k["A"], self.k["B"], self.k["C"]
        bal, site = A.ledger.balance(), "ab" * 16
        r = A.names_claim("netzwerk", 1, {"": [{"kind": "content", "value": site}]})
        self.assertEqual((r["record"]["name"], r["price"], r["days_text"]), ("@netzwerk", price_of("netzwerk"), "≈ 1 day"))
        self.assertEqual(bal - A.ledger.balance(), r["price"])
        self.assertTrue(self.wait(lambda: C.names.state("@netzwerk").get("entries")))
        res = C.names_resolve("netzwerk.byte")
        self.assertEqual((res["owner"], res["targets"]), (A.account.id, [{"kind": "content", "value": site}]))
        self.assertEqual(C.names_resolve("@netzwerk")["targets"][1], {"kind": "node", "value": A.signing_key.id})   # still the person
        # C's wallet cannot take the name, neither as @netzwerk nor as netzwerk.byte
        with self.assertRaises(ValueError):
            C.names_claim("netzwerk")
        # a second tap on the same claim pays nothing again
        again = A.names_claim("netzwerk", 1)
        self.assertEqual((again["stage"], again["price"]), ("already", 0))
        self.assertEqual(bal - A.ledger.balance(), r["price"])
        # another site: A swaps it, the person targets stay, C sees the new site
        A.names_site("netzwerk", "content", "cd" * 16)
        self.assertTrue(self.wait(lambda: C.names_resolve("netzwerk.byte")["targets"] == [{"kind": "content", "value": "cd" * 16}]))
        self.assertEqual(len(A.names.state("@netzwerk")["entries"][""]), 3)
        # a path under the name stays when the site is republished (task 0f63: names_site sent only the root entry, and a
        # set replaces all entries, so every republish from Hosting wiped name.byte/blog, /app/… and /live/…)
        A.names_mount("@netzwerk", "blog", "content", "ef" * 16)
        A.names_site("netzwerk", "content", "ab" * 16)
        ent = A.names.state("@netzwerk")["entries"]
        self.assertEqual(ent.get("blog"), [{"kind": "content", "value": "ef" * 16}])
        self.assertIn({"kind": "content", "value": "ab" * 16}, ent[""])
        self.assertEqual(len(ent[""]), 3)
        # renew twice in a row (the double tap of 15.12.): only one renewal, paid once
        bal2 = A.ledger.balance()
        self.assertEqual(A.names_renew("@netzwerk")["price"], price_of("netzwerk"))
        self.assertEqual(A.names_renew("@netzwerk")["stage"], "already")
        self.assertEqual(bal2 - A.ledger.balance(), price_of("netzwerk"))

    def test_resolve_by_asking_neighbors(self):
        A, B, C = self.k["A"], self.k["B"], self.k["C"]
        A.names_claim("fernfrage")
        self.assertTrue(self.wait(lambda: B.names.state("@fernfrage")["status"] == "active"))
        # a late node that missed the gossip: forget it on C and ask again (answer = the signed records)
        C.names.recs.pop("@fernfrage", None)
        res = C.names_resolve("fernfrage.byte", wait=4)     # the site address finds the name @fernfrage (no site yet)
        self.assertEqual(res["status"], "no-entry")
        self.assertEqual(res["owner"], A.account.id)

    def test_fake_fee_over_the_network(self):
        """A node sends a claim whose fee receipt it never had the coins for: the others drop it."""
        A, B = self.k["A"], self.k["B"]
        poor = SigningKey()
        q = sign_receipt(poor, A.ledger.network, N.FEE_TO, 10000, 0)
        rec = sr(poor, "claim", "luftnummer", fee=q)
        A._names_send([rec])
        time.sleep(1.5)
        self.assertEqual(B.names.state("luftnummer")["status"], "free")
        self.assertEqual(self.k["C"].names.state("luftnummer")["status"], "free")

    def test_nickname_found_contact_and_payment_over_a_relay(self):
        """A claims @hanspeter (fee to the Team account); C, two hops away, searches «Hans-Peter», finds the handle, sends a
        contact request through B (A is no neighbour of C), A accepts, C sends BYTE to «@hanspeter»."""
        A, B, C = self.k["A"], self.k["B"], self.k["C"]
        bal, team = A.ledger.balance(), N.FEE_TO
        r = A.names_claim("@hanspeter", 1)
        self.assertEqual(r["price"], price_of("@hanspeter"), "no ladder: the same price whatever A holds already")
        self.assertEqual(bal - A.ledger.balance(), r["price"])
        self.assertEqual(r["record"]["fee"]["to"], team)
        A.names_main("@hanspeter")
        self.assertEqual(A.names_info()["nick"], "@hanspeter")
        self.assertTrue(A.names_info()["nicks"][0]["main"])
        self.assertEqual(A.contacts_status()["profile"]["nick"], "@hanspeter")
        self.assertTrue(self.wait(lambda: C.names.state("@hanspeter").get("entries")))
        found = C.nick_search("Hans-Peter")
        self.assertEqual(len(found["hits"]), 1)
        h = found["hits"][0]
        self.assertEqual((h["name"], h["wallet"], h["device"], h["contact"], h["match"]), ("@hanspeter", A.account.id, A.signing_key.id, "", "exact"))
        self.assertIn(A.signing_key.id, h["online"])
        self.assertEqual(C.names_check("@hanspeter")["reason"], "This name is taken")
        # contact request by handle: A is not a neighbour of C, the signed request travels as an onion over B
        self.assertNotIn(A.signing_key.id, C.links)
        self.assertTrue(self.wait(lambda: A.signing_key.id in C.topo and C.signing_key.id in A.topo, 20))
        # a stranger's request costs A's price (owner 14.12. 18:50), also by handle over a relay
        self.assertEqual(C.contacts_price("@Hans-Peter")["fee"], A.contact_book.fee())
        with self.assertRaises(ValueError):
            C.contacts_request("@Hans-Peter")
        a0, c0 = A.ledger.balance(), C.ledger.balance()
        C.set_profile({"pic": "data:image/jpeg;base64," + "P" * 40000})   # a big picture must not make the request expensive
        st = C.contacts_request("@Hans-Peter", pay=A.contact_book.fee())
        self.assertEqual([x["id"] for x in st["outgoing"]], [A.signing_key.id])
        self.assertTrue(self.wait(lambda: A.contact_book.state(C.signing_key.id) == "pending_in"))
        self.assertEqual(A.contacts_status()["incoming"][0]["fee"]["amount"], A.contact_book.fee())
        self.assertTrue(self.wait(lambda: A.ledger.balance() == a0 + A.contact_book.fee()))
        # over the relay the request is a flat control packet like a payment (15.12., Phone C: 3464 B asked 6997 BYTE): the
        # sender pays the fee and a few BYTE for the relay, not the size of its picture
        self.assertTrue(self.wait(lambda: c0 - C.ledger.balance() >= A.contact_book.fee()))
        time.sleep(1)
        self.assertLess(c0 - C.ledger.balance() - A.contact_book.fee(), 1000, "relay cost of the request")
        self.assertEqual(A.contacts_status()["incoming"][0]["name"], "C")
        A.contacts_action("accept", C.signing_key.id)
        self.assertTrue(self.wait(lambda: C.contact_book.state(A.signing_key.id) == "accepted"))
        self.assertEqual(C.nick_search("hanspeter")["hits"][0]["contact"], "accepted")
        self.assertEqual(C.contacts_status()["contacts"][0]["nick"], "@hanspeter")   # the card carries the handle
        # send to the handle: the node picks A's device behind it
        for _ in range(30):     # A's relay invoice for its yes may still be on the way: measure a settled balance
            before = A.ledger.balance()
            time.sleep(0.2)
            if A.ledger.balance() == before:
                break
        self.assertEqual(C.nick_device("@hanspeter"), A.signing_key.id)
        C.pay(C.nick_device("@hanspeter"), 2500)
        self.assertTrue(self.wait(lambda: A.ledger.balance() == before + 2500))
        # a lapsed or unknown handle: honest error, nothing sent
        with self.assertRaises(ValueError):
            C.nick_device("@niemand-hier")
        with self.assertRaises(ValueError):
            C.contacts_request("@niemand-hier")


if __name__ == "__main__":
    unittest.main()
