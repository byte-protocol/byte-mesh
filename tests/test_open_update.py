"""Open updates in the node (owner 15.12.2026 18:23 «Ja, mach» + 18:24 security question, task f8fe).

- Out of the box a device follows the publishers that came with its version; a version of anybody else is shown as «not
  checked» (state "other"), never loaded and never installed by itself; picking it by hand works, installing it needs
  the user's tap.
- Nothing installs without the user: a loaded desktop bundle waits for «Install»; «install by itself» (the user's own
  switch) only takes versions rebuilt by somebody the device follows.
- The owner stops: another publisher's version takes over by the users' own choice, no key of the first publisher needed.
- A thousand versions of strangers behind one connection are one line (one version kept).
- Over the network: a rebuild note travels to the neighbour and makes the version «recommended» there; a giver that
  switched «Give copies» off gives nothing, switched on again the copy comes.
- The network line of an IPv6 neighbour is its prefix (/48), not the address (finding of task 7d10).
- 16.12. (task b278, «is it really neutral?»): the start list is a data file, not a key in the code (an empty file =
  follow nobody); the user's first-start choice «keep» / «nobody»; who rebuilt the version the device RUNS is suggested
  from the network; an Android rebuild with another app key counts as «same» by the unsigned APK.

python -X utf8 -m unittest tests.test_open_update -v
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import types
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh import update  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from test_mesh import make_config  # noqa: E402

FIRST, ANNA, STRANGER = SigningKey(), SigningKey(), SigningKey()
SRC = {"url": "source.tar", "sha256": "5" * 64, "size": 100}


def wait(cond, s=15):
    t0 = time.time()
    while time.time() - t0 < s:
        if cond():
            return True
        time.sleep(0.1)
    return False


def bundle_release(folder, key=FIRST, serial=1, latest=60, name="release", parent=""):
    rel = os.path.join(folder, name)
    os.makedirs(rel)
    zp = os.path.join(rel, f"byte-linux-{latest}.zip")
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("byte-app", os.urandom(update.PART + 999))
        z.writestr("mesh-code/mesh/node.py", b"print('new')")
    sha = hashlib.sha256(open(zp, "rb").read()).hexdigest()
    files = {"linux": {"url": os.path.basename(zp), "sha256": sha, "size": os.path.getsize(zp)}}
    m = update.sign_manifest(key, serial, 1, 1, latest, files=files, source=SRC, commit="abc1234", parent=parent)
    with open(os.path.join(rel, "byte-update.json"), "w") as f:
        json.dump(m, f)
    return rel, zp, m


class Device(unittest.TestCase):
    """UpdateState alone: follow list, what is loaded, what installs."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.rel, self.zp, self.m = bundle_release(self.d)
        self.vid = update.open_manifest(self.m)["id"]

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def state(self, **kw):
        s = update.UpdateState(None, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"}, **kw)
        return s

    def load(self, s):
        out = os.path.join(self.d, "out")
        os.makedirs(out, exist_ok=True)
        tmp = os.path.join(out, "x.part")
        shutil.copyfile(self.zp, tmp)
        return s.accept(tmp, out), out

    def test_start_list_is_data_in_the_source_tree_not_a_key_in_the_code(self):
        # the shipped file: whatever it names is followed, every entry equal; the code itself names nobody
        shipped = update.start_follow()
        self.assertTrue(all(len(k) == 64 for k in shipped))
        self.assertNotIn("RELEASE_PUB", dir(update))   # no release key constant any more
        two = os.path.join(self.d, "start.json")
        with open(two, "w") as f:
            json.dump([{"id": FIRST.id, "label": "first"}, {"id": ANNA.id, "label": "Anna"}], f)
        self.assertEqual(update.start_follow(two), {FIRST.id: "first", ANNA.id: "Anna"})
        self.assertEqual(update.start_follow(os.path.join(self.d, "missing.json")), {})   # no file: follow nobody
        s = update.UpdateState(None, app=59, platform="linux", start=update.start_follow(two))
        self.assertEqual((set(s.follow), s.follow_source), ({FIRST.id, ANNA.id}, "start"))
        s.set_follow(FIRST.id, False)   # any entry can be dropped like anybody
        self.assertEqual((list(s.follow), s.follow_source), ([ANNA.id], "own"))
        none = update.UpdateState(None, FIRST.id, app=59, platform="linux", start={})
        self.assertEqual(none.follow, {})   # the legacy signer of old manifests is NOT followed by itself
        none.offer(self.m)
        self.assertIsNone(none.target)
        self.assertEqual(none.state()["versions"][0]["state"], "other")

    def test_first_start_choice_keep_or_nobody(self):
        d = os.path.join(self.d, "node")
        os.makedirs(d)
        s = update.UpdateState(d, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"})
        s.offer(self.m)
        self.assertEqual((s.target, s.state()["follow_source"]), (self.vid, "start"))
        s.follow_nobody()   # the user's choice at the first start
        self.assertEqual((s.follow, s.follow_source, s.target), ({}, "own", None))
        self.assertFalse(s.wanted())   # nothing is loaded by itself any more
        self.assertEqual(s.state()["versions"][0]["state"], "other")
        again = update.UpdateState(d, FIRST.id, app=59, platform="linux", start={FIRST.id: "first", ANNA.id: "Anna"})
        self.assertEqual(again.follow, {})   # an own list survives a build with another start list
        # a device that never touched the list takes the start list of the build it runs
        d2 = os.path.join(self.d, "node2")
        os.makedirs(d2)
        t = update.UpdateState(d2, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"})
        t.save()
        t2 = update.UpdateState(d2, FIRST.id, app=59, platform="linux", start={ANNA.id: "Anna"})
        self.assertEqual((t2.follow, t2.follow_source), ({ANNA.id: "Anna"}, "start"))
        t2.keep_start()   # «keep»: now it is the user's own list
        t3 = update.UpdateState(d2, FIRST.id, app=59, platform="linux", start={STRANGER.id: "x"})
        self.assertEqual((t3.follow, t3.follow_source), ({ANNA.id: "Anna"}, "own"))

    def test_who_rebuilt_the_running_version_is_suggested_not_followed(self):
        from mesh import buildinfo
        old = buildinfo._cache
        buildinfo._cache = buildinfo.make("app1234", "mesh567")
        try:
            s = self.state()
            # the version this device runs (same commit label as its build id), published by the first publisher
            _r, zp, m = bundle_release(self.d, latest=59, name="running")
            m = update.sign_manifest(FIRST, 1, 1, 1, 59, files=update.open_manifest(m)["files"], source=SRC, commit="app1234/mesh567")
            s.offer(m)
            vid = update.open_manifest(m)["id"]
            self.assertEqual(s.running(), [vid])
            got = {"linux": update.open_manifest(m)["files"]["linux"]["sha256"], "source": SRC["sha256"]}
            s.sign_rebuild(ANNA, vid, got, reviewed=True)
            s.sign_rebuild(STRANGER, vid, dict(got, linux="9" * 64))   # a different file is never suggested
            sug = s.state()["suggested"]
            self.assertEqual([(x["id"], x["reviewed"]) for x in sug], [(ANNA.id, True)])
            self.assertNotIn(ANNA.id, s.follow)   # a suggestion, the user taps «Follow»
            s.set_follow(ANNA.id, True, "Anna")
            self.assertEqual(s.state()["suggested"], [])
        finally:
            buildinfo._cache = old

    def test_android_rebuild_with_another_app_key_is_the_same_by_the_unsigned_apk(self):
        from mesh import versions
        unsigned = "a" * 64
        m = update.sign_manifest(FIRST, 1, 1, 1, 60, apk_url="x.apk", apk_sha256="b" * 64, apk_size=10, source=SRC,
                                 unsigned={"android": unsigned})
        v = update.version_of(update.open_manifest(m))
        self.assertEqual(v["files"]["android-unsigned"]["sha256"], unsigned)
        same = versions.sign_rebuild(ANNA, v, {"source": SRC["sha256"], "android": "c" * 64, "android-unsigned": unsigned}, t=1)
        self.assertEqual(versions.outcome(v, same, "android"), "same")   # her signed APK differs, the content is the same
        other = versions.sign_rebuild(ANNA, v, {"source": SRC["sha256"], "android": "c" * 64}, t=1)
        self.assertEqual(versions.outcome(v, other, "android"), "different")   # without the unsigned file: another APK
        tampered = versions.sign_rebuild(ANNA, v, {"source": SRC["sha256"], "android-unsigned": "d" * 64}, t=1)
        self.assertEqual(versions.outcome(v, tampered, "android"), "different")
        self.assertIsNone(update.open_manifest(update.sign_manifest(FIRST, 2, 1, 1, 60, unsigned={"evil": "x"})))

    def test_a_strangers_version_is_not_checked_never_loaded_by_itself(self):
        s = self.state()
        _r, _z, m = bundle_release(self.d, key=STRANGER, latest=70, name="evil")
        self.assertTrue(s.offer(m))
        self.assertIsNone(s.target)
        self.assertFalse(s.wanted())   # not loaded
        v = s.state()["versions"][0]
        self.assertEqual((v["state"], v["followed"], v["publisher_label"][:4]), ("other", False, "key "))

    def test_up_to_date_only_on_evidence_never_on_silence(self):
        # task 2b66: the Phone C (0.138, follows nobody) said «Up to date» while 0.144 existed
        s = update.UpdateState(None, FIRST.id, app=59, platform="linux", start={})
        st = s.state()
        self.assertEqual((st["available"], st["up_to_date"], st["newer"], st["known_n"]), (False, False, None, 0))   # silence
        s.offer(self.m)   # a newer version of a publisher nobody follows here: no target, but news
        st = s.state()
        self.assertEqual((st["available"], st["up_to_date"]), (False, False))
        self.assertEqual((st["newer"]["latest"], st["newer"]["followed"], st["newer"]["id"]), (60, False, self.vid))
        # a followed, checked newer version is the target as before
        f = update.UpdateState(None, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"})
        f.offer(self.m)
        self.assertTrue(f.state()["available"])
        # the same version as the app, known: now (and only now) it is up to date
        c = update.UpdateState(None, FIRST.id, app=60, platform="linux", start={FIRST.id: "first"})
        c.offer(self.m)
        st = c.state()
        self.assertEqual((st["available"], st["up_to_date"], st["newer"]), (False, True, None))

    def test_nothing_installs_without_the_users_decision(self):
        s = self.state()
        s.offer(self.m)
        self.assertEqual((s.target, s.state()["trust"]), (self.vid, "check"))   # followed, not rebuilt yet
        self.assertTrue(s.wanted())   # a followed publisher's version is loaded ...
        p, out = self.load(s)
        self.assertTrue(p and s.loaded)
        self.assertFalse(s.ready)   # ... but not installed
        self.assertFalse(os.path.exists(os.path.join(out, "ready.json")))
        s.set_auto("recommended")   # the user's own switch: only versions rebuilt by somebody it follows
        self.assertFalse(s.may_install())
        s.install(None, out)   # the tap
        self.assertTrue(s.ready)
        self.assertEqual(json.load(open(os.path.join(out, "ready.json")))["id"], self.vid)

    def test_install_by_itself_only_when_rebuilt_by_somebody_followed(self):
        s = self.state()
        s.offer(self.m)
        s.set_auto("recommended")
        builder = SigningKey()
        got = {"linux": update.open_manifest(self.m)["files"]["linux"]["sha256"], "source": SRC["sha256"]}
        s.sign_rebuild(builder, self.vid, got)
        self.assertEqual(s.state()["trust"], "check")   # a stranger's rebuild makes nothing recommended
        s.set_follow(builder.id, True, "Ben")
        self.assertEqual(s.state()["trust"], "recommended")
        self.assertTrue(s.may_install())
        _p, out = self.load(s)
        self.assertTrue(s.ready)   # the user's switch: installs by itself
        bad = SigningKey()
        s.set_follow(bad.id, True)
        s.sign_rebuild(bad, self.vid, dict(got, linux="9" * 64))   # somebody followed got a different file
        self.assertEqual(s.judge(self.vid)["state"], "different")
        self.assertIsNone(s.target)   # never loaded by itself any more

    def test_picking_a_strangers_version_by_hand_still_needs_the_tap(self):
        s = self.state()
        _r, zp, m = bundle_release(self.d, key=STRANGER, latest=70, name="other")
        s.offer(m)
        vid = update.open_manifest(m)["id"]
        s.choose(vid)   # after the app's warning «not checked»
        self.assertEqual((s.target, s.state()["trust"]), (vid, "other"))
        s.set_auto("recommended")
        self.assertFalse(s.may_install())
        s.install(vid)
        self.assertTrue(s.may_install())

    def test_owner_stops_anna_takes_over(self):
        s = self.state()
        s.offer(self.m)
        _r, _z, a = bundle_release(self.d, key=ANNA, latest=61, name="anna", parent=self.vid)
        s.offer(a)
        self.assertEqual(s.body["publisher"], FIRST.id)   # shown under «Other versions», not taken
        s.set_follow(ANNA.id, True, "Anna")
        self.assertEqual((s.body["publisher"], s.body["latest_app"], s.body["parent"]), (ANNA.id, 61, self.vid))

    def test_a_retired_key_is_never_a_target_and_names_its_successor(self):
        # variant B.2 of the update review (docs/UPDATE-OPEN.md §13, task 5194): the first publisher's key retires itself
        # and names Anna; devices that followed it stop following, see Anna as a suggestion, and take nothing more from it
        d = tempfile.mkdtemp()
        try:
            s = update.UpdateState(d, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"})
            s.offer(self.m)
            self.assertEqual(s.target, self.vid)
            r = update.sign_retire(FIRST, ANNA.id, "key rotated, follow Anna")
            self.assertTrue(update.check_retire(r))
            self.assertFalse(update.check_retire(dict(r, note="changed")))      # the signature binds the words
            self.assertTrue(s.take_retire(r))
            self.assertFalse(s.take_retire(r))                                  # once
            self.assertNotIn(FIRST.id, s.follow)
            self.assertIsNone(s.target, "nothing of a retired key is a target")
            j = s.judge(self.vid)
            self.assertEqual((j["state"], j["retired"]), ("other", True))
            st = s.state()
            self.assertEqual([(x["id"], x["successor"], x["successor_followed"]) for x in st["retired"]], [(FIRST.id, ANNA.id, False)])
            self.assertIn("rotated", st["retired"][0]["note"])
            _rel, _zp, m2 = bundle_release(self.d, key=FIRST, serial=2, latest=61, name="after")   # a manifest after the retirement
            self.assertFalse(s.offer(m2), "a retired key signs no more versions")
            with self.assertRaises(ValueError):
                s.set_follow(FIRST.id, True, "first again")
            old = update.sign_retire(FIRST, None, "older", t=r["t"] - 10)
            self.assertFalse(s.take_retire(old), "an older retirement does not replace a newer one")
            s2 = update.UpdateState(d, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"})   # restart
            self.assertIn(FIRST.id, s2.retired); self.assertNotIn(FIRST.id, s2.follow)
            self.assertEqual(s2.state()["retired"][0]["successor"], ANNA.id)
            s2.set_follow(ANNA.id, True, "Anna")                                 # the user's tap on the successor
            self.assertEqual(s2.state()["retired"], [], "the hint is done once the successor is followed")
            _r, _z, a = bundle_release(self.d, key=ANNA, latest=62, name="anna", parent=self.vid)
            self.assertTrue(s2.offer(a))
            self.assertEqual(s2.body["publisher"], ANNA.id)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_a_thousand_strangers_behind_one_line_are_one_version(self):
        s = self.state()
        for i in range(200):
            s.offer(update.sign_manifest(SigningKey(), 1, 1, 1, 70 + i), line="p:one-connection")
        self.assertEqual(len(s.versions), 1)
        s.offer(update.sign_manifest(SigningKey(), 1, 1, 1, 99), line="p:other-connection")
        self.assertEqual(len(s.versions), 2)

    def test_follow_list_and_choices_survive_a_restart(self):
        d = os.path.join(self.d, "node")
        os.makedirs(d)
        s = update.UpdateState(d, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"})
        s.offer(self.m)
        s.set_follow(ANNA.id, True, "Anna")
        s.set_auto("recommended")
        s.set_gift("contacts")
        again = update.UpdateState(d, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"})
        self.assertEqual((again.target, again.auto, again.gift, again.follow[ANNA.id]), (self.vid, "recommended", "contacts", "Anna"))


class Network(unittest.TestCase):
    """Publisher (PC with the release folder) - laptop. A rebuild note over the link; the giver's «Give copies» switch."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.rel, cls.zp, cls.m = bundle_release(cls.folder)
        cls.vid = update.open_manifest(cls.m)["id"]
        pub = {"update_pub": FIRST.id, "update_start": {FIRST.id: "first"}, "update_part_wait_s": 3, "update_over_relays": False}
        lis = lambda p: [{"host": "127.0.0.1", "port": p, "kind": "wifi"}]   # noqa: E731
        cls.pc = Node(make_config(cls.folder, "PC", 18895, listen=lis(18885), update_dir=cls.rel, update_platform="windows", **pub))
        cls.lap = Node(make_config(cls.folder, "Ultrabook", 18896, connect=lis(18885), update_platform="linux", **pub))
        cls.pc.updates.app, cls.lap.updates.app = 60, 59
        cls.pc.updates.set_gift("off")   # the giver gives nothing at first
        cls.pc.start()
        cls.lap.start()

    @classmethod
    def tearDownClass(cls):
        for n in (cls.pc, cls.lap):
            n.running = False
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_the_giver_decides_then_the_copy_comes(self):
        self.assertTrue(wait(lambda: self.lap.updates.target == self.vid, 15), "the laptop did not learn the version")
        time.sleep(4)
        self.assertFalse(self.lap.updates.loaded)   # «Give copies: off» on the PC
        self.pc.update_api("/api/update/gift", {"gift": "everyone"})
        self.lap._peer_update_soon()
        self.assertTrue(wait(lambda: self.lap.updates.loaded, 30), self.lap.updates.error)
        self.assertFalse(self.lap.updates.ready)   # loaded, waits for the tap

    def test_2_a_rebuild_note_travels_and_makes_it_recommended(self):
        self.assertTrue(wait(lambda: self.lap.updates.target == self.vid, 15))
        self.assertEqual(self.lap.updates.state()["trust"], "check")
        self.lap.update_api("/api/update/follow", {"id": self.pc.signing_key.id, "on": True, "label": "my PC"})
        got = {"linux": hashlib.sha256(open(self.zp, "rb").read()).hexdigest(), "source": SRC["sha256"]}
        self.pc.update_api("/api/update/rebuild", {"version": self.vid, "files": got})   # the PC built it itself
        self.assertTrue(wait(lambda: self.lap.updates.state()["trust"] == "recommended", 10))
        self.assertEqual(self.lap.updates.state()["same_named"], [])   # names only for own devices and contacts

    def test_3_no_network_lock(self):
        self.assertFalse(self.lap.update_blocked or self.lap.updates.required())


class Lines(unittest.TestCase):
    def tag(self, n, ip):
        l = types.SimpleNamespace(kind="internet", sock=types.SimpleNamespace(getpeername=lambda: (ip, 1, 0, 0)))
        return n._net_tag(l)

    def test_ipv6_prefix_is_one_line(self):
        d = tempfile.mkdtemp()
        n = Node(make_config(d, "Tags", 18897))
        a = self.tag(n, "2a02:1210:5a3e:1::1")
        self.assertEqual(a, self.tag(n, "2a02:1210:5a3e:ffff:abcd::77"))   # same /48: one connection
        self.assertNotEqual(a, self.tag(n, "2a02:1210:5a3f::1"))           # another /48: another line
        self.assertEqual(self.tag(n, "::ffff:8.8.8.8"), self.tag(n, "8.8.8.8"))
        self.assertEqual(self.tag(n, "fd00::1"), self.tag(n, "fd00::2"))   # private: the /64 seen from here
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
