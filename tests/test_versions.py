"""Open updates without a release key (mesh/versions.py, proposal of task 7d10, owner 15.12.2026 17:38-17:41).

Unit level, no sockets:
- Version and rebuild notes: signed, any change of a field breaks the signature, the id is the hash.
- What the device shows: «recommended» only with a followed publisher and a followed builder other than the publisher;
  a thousand strangers' keys can neither make a version recommended nor turn it red; a contact's difference turns it red;
  a different source archive is always a difference; names only for own devices and contacts.
- The owner stops: another publisher builds on the last version, the network takes it over by the users' own choice, no
  key of the first publisher is needed anywhere.
- Free copies: the giver decides (everyone / contacts / own / off / own price); first copies before repeats, one line for
  a thousand keys, a higher offer first, a later flood queues behind.
- Rules: active from the next epoch with MORE than 2/3 of the stake, exactly 2/3 is not enough, keys without stake count
  nothing, a device that does not carry the rule never switches it on (split, not force), active stays active.

python -I -X utf8 -m unittest discover -s tests -p test_versions.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary, update, versions as V  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

H = {p: (c * 64) for p, c in zip(V.PLATFORMS, "abcdef")}   # fake hashes per platform
FILES = {p: {"sha256": H[p], "size": 1000} for p in ("android", "windows", "source")}


def manifest(key, name, commit, files, parent="", rules=(), t=0, serial=1):
    """A version is the publisher's signed manifest (mesh/update.py); "source" = the source archive."""
    fl = {p: {"url": p + ".bin", "sha256": f["sha256"], "size": f["size"]} for p, f in files.items() if p != "source"}
    src = dict(files["source"], url="source.tar") if "source" in files else None
    return update.sign_manifest(key, serial, 0, 0, 59, files=fl, source=src, commit=commit, parent=parent, rules=rules,
                                name=name, issued=t)


def sign_version(key, name, commit, files, parent="", rules=(), t=0):
    return update.version_of(update.open_manifest(manifest(key, name, commit, files, parent, rules, t)))


def keys(n):
    return [SigningKey() for _ in range(n)]


def got(**over):
    g = {p: H[p] for p in ("android", "windows", "source")}
    g.update(over)
    return g


class VersionNotes(unittest.TestCase):
    def test_signed_and_tamper_proof(self):
        pub = SigningKey()
        m = manifest(pub, "0.57", "3f2a9c1", FILES, rules=["batch-receipts"], t=1)
        b = update.open_manifest(m)
        self.assertEqual((b["publisher"], b["name"], b["rules"]), (pub.id, "0.57", ["batch-receipts"]))
        for old, new in (('"0.57"', '"0.58"'), ("3f2a9c1", "deadbee"), ("batch-receipts", "give-all-to-me"), (H["android"], "9" * 64)):
            self.assertIsNone(update.open_manifest(dict(m, body=m["body"].replace(old, new))), old)
        self.assertIsNone(update.open_manifest(dict(m, pub=SigningKey().id)))   # another publisher's name on it
        v = update.version_of(b)
        self.assertEqual(len(V.version_id(v)), 64)
        self.assertNotEqual(V.version_id(v), V.version_id(sign_version(SigningKey(), "0.57", "3f2a9c1", FILES, t=1)))
        r = V.sign_rebuild(SigningKey(), v, got(), reviewed=True, t=2)
        self.assertTrue(V.check_rebuild(r))
        self.assertFalse(V.check_rebuild(dict(r, reviewed=False)))
        nosrc = sign_version(pub, "0.57", "3f2a9c1", {p: f for p, f in FILES.items() if p != "source"})
        self.assertIsNone(V.outcome(nosrc, r, "android"))   # without its source archive nobody can confirm a version


class Judge(unittest.TestCase):
    def setUp(self):
        self.pub, self.b1, self.b2, self.friend = keys(4)
        self.v = sign_version(self.pub, "0.57", "3f2a9c1", FILES, t=1)

    def me(self, **kw):
        d = dict(follow={self.pub.id, self.b1.id, self.b2.id}, contacts={self.friend.id})
        d.update(kw)
        return V.Trust(**d)

    def test_recommended_needs_a_followed_builder_other_than_the_publisher(self):
        own_build = V.sign_rebuild(self.pub, self.v, got())
        self.assertEqual(V.judge(self.v, [own_build], self.me(), "android")["state"], "check")
        r = V.sign_rebuild(self.b1, self.v, got(), reviewed=True)
        j = V.judge(self.v, [own_build, r], self.me(), "android")
        self.assertEqual(j["state"], "recommended")
        self.assertEqual(j["reviewed_known"], 1)

    def test_thousand_stranger_keys_change_nothing(self):
        sy = keys(1000)
        line = {k.id: "p:one-connection" for k in sy}
        same = [V.sign_rebuild(k, self.v, got()) for k in sy]
        j = V.judge(self.v, same, self.me(line=line), "android")
        self.assertEqual(j["state"], "check")          # strangers never make it recommended
        self.assertEqual(j["same_lines"], 1)            # one connection = one line
        diff = [V.sign_rebuild(k, self.v, got(android="9" * 64)) for k in sy]
        good = V.sign_rebuild(self.b1, self.v, got())
        j = V.judge(self.v, diff + [good], self.me(line=line), "android")
        self.assertEqual(j["state"], "recommended")     # strangers cannot turn it red either
        self.assertEqual(j["different_lines"], 1)       # but the app shows: 1 line reports a difference
        self.assertEqual(j["different_named"], [])

    def test_contact_reports_difference(self):
        rs = [V.sign_rebuild(self.b1, self.v, got()), V.sign_rebuild(self.friend, self.v, got(android="9" * 64))]
        j = V.judge(self.v, rs, self.me(), "android")
        self.assertEqual(j["state"], "different")
        self.assertEqual(j["different_named"], [self.friend.id])

    def test_other_source_is_a_difference_even_with_the_same_binary(self):
        r = V.sign_rebuild(self.b1, self.v, got(source="9" * 64))
        self.assertEqual(V.judge(self.v, [r], self.me(), "android")["state"], "different")

    def test_builder_without_this_platform_counts_nothing(self):
        g = got()
        del g["android"]
        r = V.sign_rebuild(self.b1, self.v, g)
        j = V.judge(self.v, [r], self.me(), "android")
        self.assertEqual((j["state"], j["same_lines"]), ("check", 0))
        self.assertEqual(V.judge(self.v, [r], self.me(), "windows")["state"], "recommended")

    def test_not_followed_is_other(self):
        r = V.sign_rebuild(self.b1, self.v, got())
        self.assertEqual(V.judge(self.v, [r], self.me(follow={self.b1.id}), "android")["state"], "other")

    def test_owner_stops_and_anna_takes_over(self):
        """No key of the first publisher is needed: Anna publishes a version on top of the last one, builders rebuild it,
        every device decides by following her. Old and new versions stay side by side."""
        daniel, anna = self.pub, SigningKey()
        last = self.v
        a = sign_version(anna, "0.58", "77aa001", FILES, parent=V.version_id(last), t=5)
        by_id = {V.version_id(last): last, V.version_id(a): a}
        self.assertTrue(V.descends(a, V.version_id(last), by_id))
        self.assertFalse(V.descends(last, V.version_id(a), by_id))
        rs = [V.sign_rebuild(self.b1, a, got()), V.sign_rebuild(self.b2, a, got())]
        before = V.judge(a, rs, self.me(), "android")
        self.assertEqual(before["state"], "other")                       # shown, never pushed
        after = V.judge(a, rs, self.me(follow={daniel.id, anna.id, self.b1.id, self.b2.id}), "android")
        self.assertEqual(after["state"], "recommended")


class Gifts(unittest.TestCase):
    def test_the_giver_decides(self):
        own, friend, stranger = "o" * 64, "f" * 64, "s" * 64
        kw = dict(own={own}, contacts={friend})
        self.assertEqual(V.may_gift({}, stranger, **kw), 0)
        self.assertEqual(V.may_gift({"gift_price": 3}, stranger, **kw), 3)
        self.assertIsNone(V.may_gift({"gift": "contacts"}, stranger, **kw))
        self.assertEqual(V.may_gift({"gift": "contacts"}, friend, **kw), 0)
        self.assertIsNone(V.may_gift({"gift": "own"}, friend, **kw))
        self.assertIsNone(V.may_gift({"gift": "off"}, friend, **kw))
        self.assertEqual(V.may_gift({"gift": "off", "gift_price": 9}, own, **kw), 0)   # own devices always

    def test_first_copies_before_repeats_one_line_for_many_keys(self):
        q = V.GiftQueue()
        for i in range(1000):
            q.ask("p:sybil", f"k{i}", 0)
        q.gave("p:sybil", 0)                 # that line already had piece 0
        q.ask("p:honest", "h", 0)
        self.assertEqual(q.next()[1], "h")   # a thousand keys asking for a piece their line had wait behind
        self.assertEqual(q.next()[0], "p:sybil")   # idle bandwidth is not wasted

    def test_price_and_first_come(self):
        q = V.GiftQueue()
        q.ask("early", "e", 0)
        for i in range(50):
            q.ask(f"flood{i}", f"f{i}", 0)
        self.assertEqual(q.next()[1], "e")
        q.gave("early", 0)
        q.ask("early", "e", 1, price=1)
        for i in range(50, 100):
            q.ask(f"flood{i}", f"f{i}", 0)
        q.ask("late", "l", 0, price=1)
        self.assertEqual(q.next()[1], "e")   # offer 1 first, then by who came first
        self.assertEqual(q.next()[1], "l")
        self.assertEqual(q.next()[1], "f0")


class Rules(unittest.TestCase):
    NET = "test"

    def committee(self, weights, epoch=100):
        return notary.Committee(self.NET, epoch, weights)

    def test_more_than_two_thirds_switches_on_next_epoch(self):
        ks = keys(3)
        c = self.committee({k.id: 100 for k in ks})
        two = [V.sign_signal(k, self.NET, 100, ["batch"]) for k in ks[:2]]   # 200 of 300 = exactly 2/3
        self.assertEqual(V.active_rules({}, two, c, known={"batch"}), {})
        three = two + [V.sign_signal(ks[2], self.NET, 100, ["batch"])]
        self.assertEqual(V.active_rules({}, three, c, known={"batch"}), {"batch": 101})

    def test_stake_not_heads(self):
        rich, *small = keys(4)
        c = self.committee({rich.id: 700, **{k.id: 100 for k in small}})
        many = [V.sign_signal(k, self.NET, 100, ["x"]) for k in small] + [V.sign_signal(k, self.NET, 100, ["x"]) for k in keys(500)]
        self.assertEqual(V.active_rules({}, many, c, known={"x"}), {})   # 300 of 1000 stake, 500 keys without stake = 0
        self.assertEqual(V.active_rules({}, [V.sign_signal(rich, self.NET, 100, ["x"])], c, known={"x"}), {"x": 101})

    def test_unknown_rule_never_switches_on_here_and_active_stays(self):
        ks = keys(3)
        c = self.committee({k.id: 100 for k in ks})
        sig = [V.sign_signal(k, self.NET, 100, ["give-all-to-me"]) for k in ks]
        self.assertEqual(V.active_rules({}, sig, c, known={"batch"}), {})   # this device stays on the old rules: split
        c2 = self.committee({k.id: 100 for k in ks}, epoch=200)
        self.assertEqual(V.active_rules({"batch": 101}, [], c2, known={"batch"}), {"batch": 101})

    def test_wrong_epoch_or_forged_signal_counts_nothing(self):
        ks = keys(3)
        c = self.committee({k.id: 100 for k in ks})
        old = [V.sign_signal(k, self.NET, 99, ["batch"]) for k in ks]
        self.assertEqual(V.active_rules({}, old, c, known={"batch"}), {})
        s = V.sign_signal(ks[0], self.NET, 100, ["batch"])
        self.assertFalse(V.check_signal(dict(s, rules=["batch", "more"]), c))


if __name__ == "__main__":
    unittest.main()
