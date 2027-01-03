"""Name price, term and commit-reveal (owner 16.12.2026 15:33 «Ja» to task caf2; built by task 003e; steps of ten in
seconds of relay wage and the day-0 denominator since 1.1.2027 15:50/15:53, task b07f).

- Price = seconds of wage by length (10^5 for 6+ characters, 10^6 for 4-5, 10^7 for 1-3) x the wage per second of ONE
  verified relay place from the round reward of the day before, read from the node's own reward receipts
  (mesh/nameprice.py); the same for registering and changing; deterministic: two stores with the same receipts give the
  same price.
- Reference day: the last complete day settled everywhere; before it the settled rounds so far; without receipts the
  EXPECTED wage stands in: the relay pot of a day divided by the number of verified relay places the network has
  (places_fn); without any place known by one (the whole pot, as before 1.1.2027).
- Term: one year from the payment; a renewal costs the price of its day and starts the year again; after the year and the
  grace period the name is free for everybody; the free random name never expires.
- Commit-reveal: a paid claim without a certified commit, with a commit of the same epoch, with a wrong salt or another
  owner's commit gets no vote; a copycat who commits after seeing the reveal is younger and loses.
- No caps: a wallet holds as many names as it pays for, the 20th costs the same as the first; the code has no MAX_NAMES /
  MAX_NICKS / MAX_YEARS / MAX_NAMES_TOTAL and no price ladder.

python -X utf8 -m unittest tests.test_names_price
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nameprice, names, notary, reward, units  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE  # noqa: E402
from tests.test_names_confirm import E, NET, ROUND, WAGE, World  # noqa: E402

B = UNITS_PER_BYTE
HERE = os.path.dirname(os.path.abspath(__file__))


def receipts_fn(per_round: dict):
    """A wage_fn from a table {round: {account: units}} like a ledger's reward receipts."""
    def fn(r0, r1):
        total, places, rounds = 0, set(), set()
        for r in range(r0, r1):
            for acc, amount in per_round.get(r, {}).items():
                total += amount
                places.add(acc)
                rounds.add(r)
        return total, len(places), len(rounds)
    return fn


def setUpModule():
    units.configure(units.DECIMALS_NEW, units.SUPPLY_2_80)   # B above is the eight-decimals unit; the reward schedule must speak it too (task 44bc)


class PriceByLength(unittest.TestCase):
    def test_seconds_by_length(self):
        S, M, L = 10 ** 7, 10 ** 6, 10 ** 5   # owner 1.1.2027 15:53: steps of ten like the rest of the network
        self.assertEqual([nameprice.seconds("a" * n) for n in (1, 2, 3, 4, 5, 6, 7, 12, 32)], [S, S, S, M, M, L, L, L, L])
        self.assertEqual((names.price_seconds("@ab"), names.price_seconds("abcd"), names.price_seconds("@owner")), (S, M, L))
        self.assertEqual([round(nameprice.days("a" * n), 1) for n in (2, 4, 6)], [115.7, 11.6, 1.2])
        self.assertEqual([nameprice.seconds_text(s) for s in (L, M, S)], ["≈ 1 day", "≈ 12 days", "≈ 4 months"])
        self.assertEqual(nameprice.days_text(L), "≈ 1 day", "the older name takes seconds too")
        # the only line that turns a daily wage into a price: wage x seconds // 86,400
        self.assertEqual(nameprice.of_wage(86_400, "owner"), 100_000)
        self.assertEqual((nameprice.of_wage(86_400, "abcd"), nameprice.of_wage(86_400, "ab")), (1_000_000, 10_000_000))
        self.assertEqual(nameprice.of_wage(100, "owner"), 115, "integer arithmetic, rounded down")

    def test_price_is_days_times_the_daily_wage_of_a_place(self):
        # a day of 144 rounds; three places; one gets 40 EB-ish shares: the average per place is what counts
        day0 = ROUND - 2 - 1
        d = day0 // nameprice.DAY_ROUNDS - 1
        rounds = range(d * nameprice.DAY_ROUNDS, (d + 1) * nameprice.DAY_ROUNDS)
        table = {r: {"aa" * 32: 600, "bb" * 32: 300, "cc" * 32: 300} for r in rounds}
        q = nameprice.price("daniel", ROUND, receipts_fn(table))
        self.assertEqual(q["rounds"], (rounds[0], rounds[-1] + 1))
        self.assertEqual((q["places"], q["total"], q["known"]), (3, 1200 * 144, True))
        self.assertEqual(q["wage"], 1200 * 144 // 3)       # 57,600 units a day for one place (the day's total / places)
        self.assertEqual(q["price"], 57_600 * 10 ** 5 // 86_400)   # 6 letters: 100,000 s of that wage = 66,666 units
        self.assertEqual(q["price"], nameprice.of_wage(57_600, "owner"))
        self.assertEqual(nameprice.price("ab", ROUND, receipts_fn(table))["price"], 57_600 * 10 ** 7 // 86_400)
        self.assertEqual(nameprice.price("abcd", ROUND, receipts_fn(table))["price"], 57_600 * 10 ** 6 // 86_400)
        self.assertEqual(nameprice.price("abcde", ROUND, receipts_fn(table))["price"], 57_600 * 10 ** 6 // 86_400)
        self.assertEqual(q["basis"], "receipts")
        # a node that missed a round of the day computes the same price: the wage is an average per place and round,
        # normalised to a day, not a sum (so a few missing receipts never split the price between nodes)
        table2 = dict(table)
        del table2[rounds[7]]
        q2 = nameprice.price("daniel", ROUND, receipts_fn(table2))
        self.assertEqual(q2["price"], q["price"])

    def test_reference_day_is_the_last_complete_settled_day(self):
        D = nameprice.DAY_ROUNDS
        self.assertEqual(nameprice.window(0), (0, 0))
        self.assertEqual(nameprice.window(2), (0, 0))
        self.assertEqual(nameprice.window(3), (0, 1), "the first settled round counts, normalised to a day")
        self.assertEqual(nameprice.window(D + 1), (0, D - 1))
        self.assertEqual(nameprice.window(2 * D + 2), (0, D), "the first complete day")
        self.assertEqual(nameprice.window(2 * D + 50), (D, 2 * D), "the day before the day of the last settled round")
        self.assertEqual(nameprice.window(2 * D + 2), nameprice.window(2 * D + 1), "the price changes once a day, not every round")
        self.assertEqual(nameprice.window(3 * D + 1), (D, 2 * D))
        self.assertEqual(nameprice.window(3 * D + 2), (D, 2 * D))
        self.assertEqual(nameprice.window(ROUND), (((ROUND - 3) // D - 1) * D, ((ROUND - 3) // D) * D))

    def test_without_receipts_the_expected_wage_of_a_place_stands_in(self):
        """Day 0 (owner 1.1.2027 15:49/15:50, task b07f): no receipts yet, so the relay pot of a day divided by the number of
        verified relay places the network has stands in for the measured wage; without any place known, by one."""
        pot = reward.pots(0)[0] * nameprice.DAY_ROUNDS
        q = nameprice.price("owner", 0)
        self.assertEqual((q["known"], q["places"], q["basis"], q["wage"], q["price"]), (False, 0, "pot", pot, nameprice.of_wage(pot, "owner")))
        self.assertEqual(q["wage"], (2 ** 80 - 2 ** 80 * 200 // 1000) * 144, "80 % of 2^80 units x 144 rounds = 1.39 EB in era 0: the biggest possible wage (task 0a10)")
        # eight verified places in the network: each would get an eighth of the pot, so a name costs an eighth (before
        # 1.1.2027 the denominator was one and nobody could buy a name until the first settled day)
        q8 = nameprice.price("owner", 0, places_fn=lambda r: 8)
        self.assertEqual((q8["known"], q8["places"], q8["basis"], q8["wage"]), (False, 8, "places", pot // 8))
        self.assertEqual(q8["price"], nameprice.of_wage(pot // 8, "owner"))
        self.assertLess(q8["price"] * 8, q["price"] + 8)
        self.assertEqual(nameprice.price("ab", 0, places_fn=lambda r: 8)["price"], nameprice.of_wage(pot // 8, "ab"), "short names: the same denominator")
        # the place count is only the fallback: with receipts the measured wage wins, whatever places_fn says
        q = nameprice.price("owner", ROUND, lambda r0, r1: (0, 0), places_fn=lambda r: 8)
        self.assertEqual((q["basis"], q["price"]), ("places", nameprice.of_wage(reward.pots(ROUND)[0] * nameprice.DAY_ROUNDS // 8, "owner")))
        q = nameprice.price("owner", ROUND, lambda r0, r1: (0, 0))
        self.assertEqual(q["price"], nameprice.of_wage(reward.pots(ROUND)[0] * nameprice.DAY_ROUNDS, "owner"))
        # a broken place count, or none, never breaks the price: the whole pot stands in
        self.assertEqual(nameprice.price("owner", 0, places_fn=lambda r: 1 // 0)["basis"], "pot")
        self.assertEqual(nameprice.price("owner", 0, places_fn=lambda r: 0)["basis"], "pot")
        # a partial first day: 10 settled rounds, normalised to a day
        q = nameprice.price("owner", 12, lambda r0, r1: (50 * (r1 - r0), 1), places_fn=lambda r: 8)
        self.assertEqual((q["rounds"], q["wage"], q["price"], q["basis"]), ((0, 10), 50 * 144, nameprice.of_wage(50 * 144, "owner"), "receipts"))

    def test_price_falls_with_halvings_and_growth_but_stays_one_relay_day(self):
        era1 = reward.HALVING_ROUNDS + 5 * nameprice.DAY_ROUNDS
        for r_now, n_places in ((ROUND, 3), (era1, 1000), (era1, 10 ** 6)):
            r0, r1 = nameprice.window(r_now)
            pot = reward.pots(r0)[0]
            per_place = pot // n_places
            fn = lambda a, b, pp=per_place, n=n_places: (pp * n * (b - a), n)   # noqa: E731
            q = nameprice.price("owner", r_now, fn)
            self.assertEqual(q["wage"], per_place * nameprice.DAY_ROUNDS, "exactly one day of this place's wage")
            self.assertEqual(q["price"], nameprice.of_wage(per_place * nameprice.DAY_ROUNDS, "owner"), "100,000 s of it")
        self.assertLess(reward.pots(era1)[0], reward.pots(0)[0])

    def test_same_receipts_same_price_on_every_node(self):
        w = World()
        a, b = w.store(), w.store()
        self.assertEqual(a.price_now("owner"), b.price_now("owner"))
        self.assertEqual(a.price("owner", SigningKey().id), nameprice.of_wage(WAGE, "owner"))
        # the wallet's own free name costs nothing, any chosen name the same for everybody
        k1, k2 = SigningKey(), SigningKey()
        self.assertEqual(a.price(names.free_names(k1.id)[0], k1.id), 0)
        self.assertEqual(a.price("@wanderer", k1.id), a.price("@wanderer", k2.id))
        self.assertEqual(a.quote("@ab", k1.id)["days_text"], "≈ 4 months")


class TermAndRenewal(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.cs = [self.w.store() for _ in self.w.conf]
        self.alice, self.bob = SigningKey(), SigningKey()

    def confirmed(self, key, name, prev="", op="claim"):
        r = self.w.paid_claim(key, name, self.cs) if op == "claim" else self.w.record(key, op, name, prev)
        b = self.w.certify(self.cs, r)
        self.assertIsNotNone(b, (op, name))
        full = self.w.fee(key, r, b, self.cs)
        self.assertIsNotNone(full)
        for st in self.cs:
            st.add_bundle(full)
        return r, full

    def test_one_year_from_the_payment_then_grace_then_free(self):
        r, full = self.confirmed(self.alice, "daniel")
        st = self.cs[0]
        s = st.state("daniel")
        self.assertEqual(s["expires"], r["t"] + names.YEAR)
        self.assertFalse(s["never_expires"])
        self.assertEqual(st.state("daniel", r["t"] + names.YEAR + names.DAY)["status"], "grace")
        self.assertEqual(st.state("daniel", r["t"] + names.YEAR + names.GRACE + 1)["status"], "free")
        self.assertIsNone(st.can_claim("daniel", self.bob.id, r["t"] + names.YEAR + names.GRACE + 1), "free for everybody")

    def test_renewal_costs_the_price_of_its_day_and_starts_the_year_again(self):
        r, full = self.confirmed(self.alice, "daniel")
        self.w.clk[0] += 300 * names.DAY
        st = self.cs[0]
        self.assertEqual(st.price("owner", self.alice.id), nameprice.of_wage(WAGE, "owner"), "a renewal costs the price valid today (same wage here)")
        rn, fulln = self.confirmed(self.alice, "owner", prev=names.rec_id(r), op="renew")
        self.assertEqual(fulln["fee"]["amount"], nameprice.of_wage(WAGE, "owner"))
        self.assertEqual(st.state("owner")["expires"], rn["t"] + names.YEAR, "one year from this payment")
        # a renewal in the grace period too
        self.w.clk[0] = rn["t"] + names.YEAR + 10 * names.DAY
        self.assertEqual(st.state("daniel")["status"], "grace")
        rn2, _ = self.confirmed(self.alice, "daniel", prev=names.rec_id(rn), op="renew")
        self.assertEqual((st.state("daniel")["status"], st.state("daniel")["expires"]), ("active", rn2["t"] + names.YEAR))

    def test_renewal_price_follows_the_wage_of_the_day(self):
        """The same name costs less when the relay wage per place fell (more places), more when it rose: the price is the
        one of the renewal day, never the one of the first purchase."""
        r, full = self.confirmed(self.alice, "owner")
        self.assertEqual(full["fee"]["amount"], nameprice.of_wage(WAGE, "owner"))
        cheaper = [self.w.store() for _ in self.w.conf]
        for st in cheaper:
            st.wage_fn = lambda r0, r1: (WAGE * 3 * (r1 - r0) // nameprice.DAY_ROUNDS, 30)   # ten times the places
            st.add_bundle(full)
        low = nameprice.of_wage(WAGE // 10, "owner")
        self.assertEqual(cheaper[0].price("owner", self.alice.id), low)
        rn = self.w.record(self.alice, "renew", "owner", names.rec_id(r))
        b = self.w.certify(cheaper, rn)
        self.assertIsNone(self.w.fee(self.alice, rn, b, cheaper, amount=low - 1), "below the price of the day: no vote")
        fulln = self.w.fee(self.alice, rn, b, cheaper, amount=low)
        self.assertIsNotNone(fulln)

    def test_old_records_with_years_other_than_one_are_refused(self):
        st = self.cs[0]
        r = self.w.record(self.alice, "claim", "daniel", "", years=5, commit="00" * 32, salt="11" * 16)
        self.assertEqual(st.add(r), "invalid:years")
        r = self.w.record(self.alice, "claim", "daniel", "", years=1, commit="00" * 32, salt="11" * 16)
        self.assertEqual(st.add(r), "new", "years 1 (older apps) is the same as no years")

    def test_free_name_never_expires_and_a_paid_one_does(self):
        st = self.cs[0]
        free = names.free_names(self.alice.id)[0]
        st.add(self.w.record(self.alice, "claim", free, ""))
        self.assertTrue(st.state(free, self.w.clk[0] + 100 * names.YEAR)["status"] == "active")
        r, full = self.confirmed(self.alice, "@wanderer")
        self.assertEqual(st.state("@wanderer", r["t"] + 2 * names.YEAR)["status"], "free")


class CommitReveal(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.cs = [self.w.store() for _ in self.w.conf]
        self.alice, self.eve = SigningKey(), SigningKey()

    def test_reveal_without_commit_gets_no_vote(self):
        r = self.w.record(self.alice, "claim", "daniel", "", commit="00" * 32, salt="11" * 16)
        self.assertIsNone(self.w.certify(self.cs, r))
        r = self.w.record(self.alice, "claim", "daniel", "")        # no commit fields at all: not even well-formed
        self.assertEqual(self.cs[0].add(r), "invalid:commit")

    def test_commit_of_the_same_epoch_is_too_young_a_later_one_passes(self):
        salt = names.new_salt()
        h = names.commit_hash("daniel", salt, self.alice.id)
        c = names.sign_record(self.alice, "commit", names.COMMIT + h, prev="", t=int(self.w.clk[0]))
        b = self.w.certify(self.cs, c)
        self.assertIsNotNone(b, "the commit is certified at once")
        for st in self.cs:
            self.assertTrue(st.add_bundle(b))
        self.assertIsNotNone(self.cs[0].commit_bundle(h))
        r = self.w.record(self.alice, "claim", "daniel", "", commit=h, salt=salt)
        self.assertIsNone(self.w.certify(self.cs, r), "same epoch as the commit: no vote")
        self.w.clk[0] += E
        rb = self.w.certify(self.cs, r)
        self.assertIsNotNone(rb, "one epoch later the reveal is certified")
        full = self.w.fee(self.alice, r, rb, self.cs)
        self.assertEqual(full["fee"]["amount"], nameprice.of_wage(WAGE, "owner"))
        for st in self.cs:
            st.add_bundle(full)
        self.assertEqual(self.cs[1].state("daniel")["owner"], self.alice.id)

    def test_wrong_salt_or_another_owners_commit_gets_no_vote(self):
        h, salt = self.w.commit(self.alice, "daniel", self.cs)
        bad = self.w.record(self.alice, "claim", "daniel", "", commit=h, salt=names.new_salt())
        self.assertIsNone(self.w.certify(self.cs, bad), "wrong salt")
        theft = self.w.record(self.eve, "claim", "daniel", "", commit=h, salt=salt)
        self.assertIsNone(self.w.certify(self.cs, theft), "Alice's commit does not reveal for Eve")
        good = self.w.record(self.alice, "claim", "daniel", "", commit=h, salt=salt)
        self.assertIsNotNone(self.w.certify(self.cs, good))

    def test_a_copycat_who_sees_the_reveal_is_always_younger_and_loses(self):
        """Eve is a confirmer: she sees Alice's reveal in the vote request. Her own commit for the same name can only be
        made now, so it is of this epoch and gets no vote before the next one; Alice's reveal is certified in this one."""
        h, salt = self.w.commit(self.alice, "daniel", self.cs)
        r_alice = self.w.record(self.alice, "claim", "daniel", "", commit=h, salt=salt)
        # Eve (confirmer 0) reads the name from the request and commits at once
        eve = self.w.conf[0]
        salt_e = names.new_salt()
        h_e = names.commit_hash("daniel", salt_e, eve.id)
        c_e = names.sign_record(eve, "commit", names.COMMIT + h_e, prev="", t=int(self.w.clk[0]))
        b_e = self.w.certify(self.cs, c_e)
        for st in self.cs:
            st.add_bundle(b_e)
        r_eve = self.w.record(eve, "claim", "daniel", "", commit=h_e, salt=salt_e)
        self.assertIsNone(self.w.certify(self.cs, r_eve), "Eve's commit is of this epoch: too young")
        self.assertIsNotNone(self.w.certify(self.cs, r_alice), "Alice's reveal is certified now")
        self.w.clk[0] += E
        self.assertIsNone(self.w.certify(self.cs, r_eve), "the slot is Alice's for good")

    def test_commits_are_forgotten_after_their_time(self):
        h, salt = self.w.commit(self.alice, "daniel", self.cs)
        st = self.cs[0]
        self.assertTrue(st.commit_ready(h, self.w.epoch()))
        self.w.clk[0] += (names.COMMIT_EPOCHS + 1) * E
        self.assertFalse(st.commit_ready(h, self.w.epoch()))
        self.assertEqual(st.prune_commits(self.w.epoch()), 1)
        self.assertIsNone(st.commit_bundle(h))

    def test_commit_hides_the_name(self):
        h, salt = self.w.commit(self.alice, "daniel", self.cs)
        b = self.cs[0].commit_bundle(h)
        self.assertNotIn("daniel", str(b))
        self.assertNotIn(salt, str(b))
        self.assertEqual(b["record"]["name"], names.COMMIT + h)


class NoCaps(unittest.TestCase):
    def test_a_wallet_holds_as_many_names_as_it_pays_for_at_the_same_price(self):
        w = World()
        cs = [w.store() for _ in w.conf]
        alice = SigningKey()
        prices = set()
        for i in range(20):
            name = f"name-{i:02d}"
            prices.add(cs[0].price(name, alice.id))
            self.assertIsNone(cs[0].can_claim(name, alice.id))
            r = w.paid_claim(alice, name, cs)
            b = w.certify(cs, r)
            full = w.fee(alice, r, b, cs)
            self.assertIsNotNone(full, name)
            for st in cs:
                st.add_bundle(full)
            w.clk[0] += 1
        self.assertEqual(prices, {nameprice.of_wage(WAGE, "name-00")}, "the 20th name costs the same as the first")
        self.assertEqual(len(cs[0].owned_by(alice.id)), 20)
        self.assertTrue(all(s["status"] == "active" for s in cs[0].owned_by(alice.id)))
        self.assertIsNone(cs[0].can_claim("name-20", alice.id), "no «at most n names per wallet»")

    def test_no_caps_and_no_ladder_left_in_the_code(self):
        src = open(os.path.join(HERE, "..", "mesh", "names.py"), encoding="utf-8").read()
        body = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith(("#", "\"", "'", "cap", "«")))
        for cap in ("MAX_NAMES =", "MAX_NICKS =", "MAX_YEARS =", "MAX_NAMES_TOTAL =", "_over_limit", "base_price(", "per wallet\""):
            self.assertNotIn(cap, body, cap)
        self.assertFalse(re.search(r"\(1 \+ (len\(held\)|self\.paid_count)", src), "no price ladder by names held")
        node = open(os.path.join(HERE, "..", "mesh", "node.py"), encoding="utf-8").read()
        self.assertNotIn("(1 + len(held))", node)
        for cap in ("names.MAX_NAMES", "names.MAX_NICKS", "names.MAX_YEARS", "names.base_price", "nick_limit"):
            self.assertNotIn(cap, node, cap)
        self.assertFalse(hasattr(names, "MAX_NAMES") or hasattr(names, "MAX_NICKS") or hasattr(names, "MAX_YEARS")
                         or hasattr(names, "MAX_NAMES_TOTAL") or hasattr(names, "base_price"))


if __name__ == "__main__":
    unittest.main()
