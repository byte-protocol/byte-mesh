"""Tests: signed updates (tampered discarded, a stranger's version never loaded by itself, the user's tap installs) and
no network lock any more: an old client stays connected whatever minimum a manifest names (owner 15.12.2026 18:23).

python -I -X utf8 -m unittest tests.test_update -v
"""
import hashlib
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh import update  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from test_mesh import make_config  # noqa: E402

RELEASE = SigningKey()
START = {RELEASE.id: "release"}   # the start list a device follows (data, not code: task b278)
ATTACKER = SigningKey()


def wait(cond, s=15):
    t0 = time.time()
    while time.time() - t0 < s:
        if cond():
            return True
        time.sleep(0.1)
    return False


class Platform(unittest.TestCase):
    """Which file a device installs (task e578: phones loaded desktop zips because the Android app says "platform", not "update_platform")."""

    def test_android_app_config_wins(self):
        self.assertEqual(update.this_platform({"platform": "android"}), "android")
        self.assertEqual(update.this_platform({"update_platform": "linux-armv7"}), "linux-armv7")
        self.assertEqual(update.this_platform({"update_platform": "linux-armv7", "platform": "android"}), "linux-armv7")

    def test_android_interpreter_is_android_even_without_config(self):
        old = os.environ.get("ANDROID_ROOT")
        os.environ["ANDROID_ROOT"] = "/system"
        try:
            self.assertEqual(update.this_platform({}), "android")
            self.assertEqual(update.this_platform(None), "android")
        finally:
            if old is None:
                del os.environ["ANDROID_ROOT"]
            else:
                os.environ["ANDROID_ROOT"] = old

    def test_checked_file_survives_a_restart(self):
        d = tempfile.mkdtemp()
        apk = os.urandom(3000)
        m = update.sign_manifest(RELEASE, 4, 1, 1, 2, "byte-android-2.apk", hashlib.sha256(apk).hexdigest(), len(apk))
        s = update.UpdateState(d, RELEASE.id, app=1, platform="android", start=START)
        s.offer(m)
        os.makedirs(os.path.join(d, "update"))
        tmp = os.path.join(d, "update", "x.part")
        with open(tmp, "wb") as f:
            f.write(apk)
        self.assertTrue(s.accept(tmp, os.path.join(d, "update")))
        again = update.UpdateState(d, RELEASE.id, app=1, platform="android", start=START)   # the node starts again
        self.assertTrue(again.state()["downloaded"])
        self.assertFalse(again.wanted())
        with open(again.apk_path, "r+b") as f:   # a changed file does not count
            f.write(b"\0")
        third = update.UpdateState(d, RELEASE.id, app=1, platform="android", start=START)
        self.assertFalse(third.state()["downloaded"])
        self.assertTrue(third.wanted())

    def test_newer_release_is_wanted_while_an_older_one_waits_for_the_tap(self):
        """Phone A Phone F 15.12.: 0.58 loaded, nobody tapped Install (broken screen), then 0.59 and 0.60 came; the node kept
        the old file as «downloaded», never loaded the new one and had nothing to hand on to the Phone A behind it."""
        d = tempfile.mkdtemp()
        apk = os.urandom(3000)
        s = update.UpdateState(d, RELEASE.id, app=1, platform="android", start=START)
        s.offer(update.sign_manifest(RELEASE, 4, 1, 1, 2, "byte-android-2.apk", hashlib.sha256(apk).hexdigest(), len(apk)))
        os.makedirs(os.path.join(d, "update"))
        tmp = os.path.join(d, "update", "x.part")
        with open(tmp, "wb") as f:
            f.write(apk)
        self.assertTrue(s.accept(tmp, os.path.join(d, "update")))
        self.assertFalse(s.wanted())
        self.assertTrue(s.offer(update.sign_manifest(RELEASE, 5, 1, 1, 3, "byte-android-3.apk", "ab" * 32, 10)))
        self.assertTrue(s.wanted())
        self.assertFalse(s.state()["downloaded"])
        self.assertTrue(s.offer(update.sign_manifest(RELEASE, 6, 1, 1, 3, "byte-android-3.apk", "ab" * 32, 10)))
        self.assertTrue(s.wanted())   # same version signed again: still the one to load

    def test_state_of_an_android_node_wants_the_apk(self):
        s = update.UpdateState(None, RELEASE.id, app=1, platform=update.this_platform({"platform": "android"}), start=START)
        s.offer(update.sign_manifest(RELEASE, 3, 1, 1, 2, "byte-android-2.apk", "ab" * 32, 10))
        self.assertEqual(s.artifact()[3], "apk")
        self.assertTrue(s.state()["file"])


class VersionName(unittest.TestCase):
    def test_one_source_name_and_code(self):
        # one source: APP_VERSION_NAME ("0.5"); the code for comparisons and android:versionCode follows from it
        self.assertRegex(update.APP_VERSION_NAME, r"^\d+\.\d+$")
        self.assertEqual(update.APP_VERSION, update.version_code(update.APP_VERSION_NAME))
        self.assertEqual(update.version_name(update.APP_VERSION), update.APP_VERSION_NAME)
        self.assertEqual([update.version_code(n) for n in ("0.5", "0.6", "0.10", "0.99", "0.100", "1.0")], [5, 6, 10, 99, 100, 1000])
        self.assertEqual([update.version_name(c) for c in (5, 6, 10, 99, 100, 1000)], ["0.5", "0.6", "0.10", "0.99", "0.100", "1.0"])
        st = update.UpdateState(None, app=5).state()
        self.assertEqual((st["app"], st["app_name"]), (5, "0.5"))


class Manifest(unittest.TestCase):
    def test_valid_and_tampered(self):
        m = update.sign_manifest(RELEASE, 1, 2, 1, 2)
        self.assertEqual(update.open_manifest(m, RELEASE.id)["min_app"], 2)
        t = dict(m, body=m["body"].replace('"min_app":2', '"min_app":0'))
        self.assertIsNone(update.open_manifest(t, RELEASE.id))                      # body changed
        self.assertIsNone(update.open_manifest(dict(update.sign_manifest(ATTACKER, 1, 2, 1, 2), pub=RELEASE.id)))   # not signed by the key it names
        self.assertEqual(update.open_manifest(update.sign_manifest(ATTACKER, 1, 2, 1, 2))["publisher"], ATTACKER.id)   # a publisher of its own
        self.assertIsNone(update.open_manifest({"body": m["body"]}, RELEASE.id))    # no signature
        self.assertIsNone(update.open_manifest("junk", RELEASE.id))

    def test_serial_only_rises(self):
        s = update.UpdateState(None, RELEASE.id, app=1, start=START)
        self.assertTrue(s.offer(update.sign_manifest(RELEASE, 5, 2, 1, 2)))
        self.assertFalse(s.offer(update.sign_manifest(RELEASE, 4, 0, 0, 3)))   # an older serial of the same publisher
        self.assertEqual(s.body["serial"], 5)
        self.assertFalse(s.required())                                          # a minimum never locks anything
        self.assertTrue(s.offer(update.sign_manifest(ATTACKER, 9, 0, 0, 9)))   # known now, as a version of its own
        self.assertEqual((s.body["serial"], s.state()["latest"]), (5, 2))      # but never the target: not followed
        other = [v for v in s.state()["versions"] if v["publisher"] == ATTACKER.id][0]
        self.assertEqual((other["state"], other["followed"], other["target"]), ("other", False, False))

    def test_persisted(self):
        d = tempfile.mkdtemp()
        update.UpdateState(d, RELEASE.id, app=1, start=START).offer(update.sign_manifest(RELEASE, 3, 2, 1, 2))
        self.assertEqual(update.UpdateState(d, RELEASE.id, app=1, start=START).body["serial"], 3)
        again = update.UpdateState(d, ATTACKER.id, app=1, start=START)   # the legacy signer changes nothing: the list is kept
        self.assertEqual((again.body["publisher"], list(again.follow)), (RELEASE.id, [RELEASE.id]))
        shutil.rmtree(d)


class Download(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.apk = os.urandom(5000)
        cls.www = os.path.join(cls.dir, "www")
        os.makedirs(cls.www)
        open(os.path.join(cls.www, "good.apk"), "wb").write(cls.apk)
        open(os.path.join(cls.www, "bad.apk"), "wb").write(cls.apk[:-1] + bytes([cls.apk[-1] ^ 1]))

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=cls.www, **k)

            def log_message(self, *a):
                pass

        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def publish(self, key, url, serial=1):
        m = update.sign_manifest(key, serial, 2, 1, 2, url, hashlib.sha256(self.apk).hexdigest(), len(self.apk))
        with open(os.path.join(self.www, "byte-update.json"), "w") as f:
            json.dump(m, f)

    def test_signed_update_is_loaded(self):
        self.publish(RELEASE, "good.apk")
        s = update.UpdateState(None, RELEASE.id, app=1, platform="android", start=START)
        self.assertTrue(s.fetch(self.base))
        p = s.download(self.base, os.path.join(self.dir, "out1"))
        with open(p, "rb") as f:
            self.assertEqual(f.read(), self.apk)
        self.assertTrue(s.state()["downloaded"])

    def test_version_of_a_publisher_not_followed_is_never_loaded(self):
        self.publish(ATTACKER, "good.apk")
        s = update.UpdateState(None, RELEASE.id, app=1, platform="android", start=START)
        s.fetch(self.base)
        self.assertEqual((s.target, s.state()["available"]), (None, False))
        self.assertIsNone(s.download(self.base, os.path.join(self.dir, "out2")))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "out2")))

    def test_tampered_apk_is_discarded(self):
        self.publish(RELEASE, "bad.apk")    # the hash in the signed manifest belongs to good.apk
        s = update.UpdateState(None, RELEASE.id, app=1, platform="android", start=START)
        s.fetch(self.base)
        self.assertIsNone(s.download(self.base, os.path.join(self.dir, "out3")))
        self.assertIn("does not match", s.error)
        self.assertEqual(os.listdir(os.path.join(self.dir, "out3")), [])   # no file left behind

    def test_node_loads_update_and_serves_it_to_the_app(self):
        import urllib.request
        from mesh.node import app_server
        self.publish(RELEASE, "good.apk")
        k = Node(make_config(self.dir, "Api", 18693, update_url=self.base, update_pub=RELEASE.id, update_start=START, update_platform="android"))
        k.updates.app = 1
        st = k.update_check()
        self.assertTrue(st["downloaded"] and st["available"], st)
        srv = app_server(k)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            def call(path, token="t"):
                r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", headers={"X-Byte-Token": token})
                return urllib.request.urlopen(r).read()
            self.assertEqual(call("/api/update/apk"), self.apk)
            self.assertIn("manifest", json.loads(call("/api/update")))
            with self.assertRaises(urllib.error.HTTPError):
                call("/api/update/apk", token="wrong")       # no token, no APK
        finally:
            srv.shutdown()

    def test_no_download_if_already_current(self):
        self.publish(RELEASE, "good.apk")
        s = update.UpdateState(None, RELEASE.id, app=2, start=START)
        s.fetch(self.base)
        self.assertIsNone(s.download(self.base, os.path.join(self.dir, "out4")))


class NoGate(unittest.TestCase):
    """No network lock (owner 15.12.2026 18:23): a server knows a manifest with minimum app 3, a new (app 3) and an old
    client (app 1) both stay connected; nobody's manifest pauses anything."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        lis = [{"host": "127.0.0.1", "port": 18671, "kind": "wifi"}]
        con = [{"host": "127.0.0.1", "port": 18671, "kind": "wifi"}]
        pub = {"update_pub": RELEASE.id, "update_start": START}
        cls.s = Node(make_config(o, "Server", 18690, listen=lis, **pub))
        cls.new = Node(make_config(o, "New", 18691, connect=con, **pub))
        cls.old = Node(make_config(o, "Old", 18692, connect=con, **pub))
        cls.s.updates.app = cls.new.updates.app = 2
        cls.old.updates.app = 1
        g = create_genesis("BYTE-network-test", [[cls.old.account.id, 100000], [cls.s.account.id, 100000]])
        for n in (cls.s, cls.new, cls.old):
            n.set_genesis(g)
            n.online = True
        cls.s.updates.offer(update.sign_manifest(RELEASE, 1, 3, 1, 3))   # «minimum app 3»: shown, never enforced
        cls.s.start()
        cls.old.start()
        time.sleep(2)
        cls.new.start()

    @classmethod
    def tearDownClass(cls):
        for n in (cls.s, cls.new, cls.old):
            n.running = False

    def test_1_old_and_new_clients_stay_connected(self):
        self.assertTrue(wait(lambda: {"New", "Old"} <= {l.peer["name"] for l in self.s.links.values() if l.open}))
        self.assertTrue(wait(lambda: self.old.updates.body is not None), "the old client did not learn the version")
        self.assertFalse(self.old.update_blocked or self.old.updates.state()["required"])
        self.assertTrue(self.old.updates.state()["available"])   # it is offered, the user decides
        time.sleep(1)
        self.assertTrue(any(l.peer["name"] == "Old" for l in self.s.links.values() if l.open))

    def test_2_a_strangers_minimum_changes_nothing(self):
        self.new._take_manifest(update.sign_manifest(ATTACKER, 99, 50, 50, 50))
        self.assertFalse(self.new.update_blocked)
        self.assertNotEqual((self.new.updates.body or {}).get("publisher"), ATTACKER.id)
        self.assertTrue(any(l.peer["name"] == "New" for l in self.s.links.values() if l.open))


if __name__ == "__main__":
    unittest.main()


class Bundle(unittest.TestCase):
    """Desktop update: signed zip bundle -> checked -> unpacked into staged/<N>, announced in ready.json."""

    @classmethod
    def setUpClass(cls):
        import zipfile
        cls.dir = tempfile.mkdtemp()
        cls.www = os.path.join(cls.dir, "www")
        os.makedirs(cls.www)

        def bundle(name, extra=None):
            p = os.path.join(cls.www, name)
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("byte-app", b"program")
                z.writestr("mesh-code/mesh/node.py", b"print('new')")
                for n, d in (extra or {}).items():
                    z.writestr(n, d)
            return p
        cls.good, cls.evil = bundle("good.zip"), bundle("evil.zip", {"../../outside.txt": b"x"})

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=cls.www, **k)

            def log_message(self, *a):
                pass

        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def publish(self, key, name, platform="linux", shown=None):
        data = open(os.path.join(self.www, shown or name), "rb").read()
        files = {platform: {"url": name, "sha256": hashlib.sha256(open(os.path.join(self.www, name), "rb").read()).hexdigest(), "size": len(data)}}
        with open(os.path.join(self.www, "byte-update.json"), "w") as f:
            json.dump(update.sign_manifest(key, 1, 1, 1, 2, files=files), f)

    def test_signed_bundle_is_staged_and_announced(self):
        self.publish(RELEASE, "good.zip")
        s = update.UpdateState(None, RELEASE.id, app=1, platform="linux", start=START)
        self.assertTrue(s.fetch(self.base))
        out = os.path.join(self.dir, "o1")
        self.assertTrue(s.download(self.base, out))
        self.assertFalse(os.path.exists(os.path.join(out, "ready.json")))   # loaded and checked, waits for the user
        self.assertEqual((s.state()["downloaded"], s.state()["staged"]), (True, False))
        s.install(None, out)   # the user's tap «Install»
        ready = json.load(open(os.path.join(out, "ready.json")))
        self.assertEqual((ready["version"], ready["platform"]), (2, "linux"))
        self.assertEqual(open(os.path.join(ready["dir"], "byte-app"), "rb").read(), b"program")
        self.assertTrue(os.path.exists(os.path.join(ready["dir"], "mesh-code", "mesh", "node.py")))
        self.assertTrue(s.state()["staged"])

    def test_bundle_for_another_platform_is_not_taken(self):
        self.publish(RELEASE, "good.zip", platform="windows")
        s = update.UpdateState(None, RELEASE.id, app=1, platform="linux", start=START)
        s.fetch(self.base)
        self.assertIsNone(s.download(self.base, os.path.join(self.dir, "o2")))

    def test_unsafe_path_rejects_the_whole_bundle(self):
        self.publish(RELEASE, "evil.zip")
        s = update.UpdateState(None, RELEASE.id, app=1, platform="linux", start=START)
        s.fetch(self.base)
        s.install()   # even after the user's tap
        out = os.path.join(self.dir, "o3")
        self.assertIsNone(s.download(self.base, out))
        self.assertIn("unsafe", s.error)
        self.assertFalse(os.path.exists(os.path.join(out, "ready.json")))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "outside.txt")))

    def test_changed_bundle_does_not_match_the_signature(self):
        self.publish(RELEASE, "good.zip", shown="evil.zip")   # signed size/hash differ from what is served? hash is of good.zip
        with open(os.path.join(self.www, "byte-update.json")) as f:
            m = json.load(f)
        b = json.loads(m["body"]); b["files"]["linux"]["sha256"] = "0" * 64
        m2 = update.sign_manifest(RELEASE, 2, 1, 1, 2, files=b["files"])
        json.dump(m2, open(os.path.join(self.www, "byte-update.json"), "w"))
        s = update.UpdateState(None, RELEASE.id, app=1, platform="linux", start=START)
        s.fetch(self.base)
        self.assertIsNone(s.download(self.base, os.path.join(self.dir, "o4")))
        self.assertIn("does not match", s.error)


class OverMesh(unittest.TestCase):
    """Update without internet and without a server: a release holder (config update_dir with the signed byte-update.json
    and its files) serves the files over BYTE links; a device that got its file checked serves it on (same platform)."""

    @classmethod
    def setUpClass(cls):
        import zipfile
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        rel = os.path.join(o, "release")
        os.makedirs(rel)
        zp = os.path.join(rel, "byte-linux-2.zip")
        with zipfile.ZipFile(zp, "w") as z:   # several pieces: random data that does not compress
            z.writestr("byte-app", os.urandom(3 * update.PART + 1234))
            z.writestr("mesh-code/mesh/node.py", b"print('new')")
        ap = os.path.join(rel, "byte-app-2.apk")
        with open(ap, "wb") as f:
            f.write(os.urandom(update.PART + 77))
        files = {p: {"url": os.path.basename(f), "sha256": hashlib.sha256(open(f, "rb").read()).hexdigest(),
                     "size": os.path.getsize(f)} for p, f in (("linux", zp), ("android", ap))}
        with open(os.path.join(rel, "byte-update.json"), "w") as f:
            json.dump(update.sign_manifest(RELEASE, 7, 1, 1, 2, files=files), f)
        cls.zip_sha = files["linux"]["sha256"]
        pub = {"update_pub": RELEASE.id, "update_start": START, "update_part_wait_s": 5}
        lis = lambda p: [{"host": "127.0.0.1", "port": p, "kind": "wifi"}]   # noqa: E731
        cls.holder = Node(make_config(o, "Holder", 18695, listen=lis(18675), update_dir=rel, update_platform="windows", **pub))
        cls.a = Node(make_config(o, "LinuxA", 18696, listen=lis(18676), connect=lis(18675), update_platform="linux", **pub))
        cls.b = Node(make_config(o, "Phone", 18697, connect=lis(18675), update_platform="android", **pub))
        cls.c = Node(make_config(o, "LinuxC", 18698, connect=lis(18676), update_platform="linux", **pub))
        cls.holder.updates.app = 2
        for n in (cls.a, cls.b, cls.c):
            n.updates.app = 1
        cls.holder.start()
        cls.a.start()
        cls.b.start()
        time.sleep(1)
        cls.c.start()

    @classmethod
    def tearDownClass(cls):
        for n in (cls.holder, cls.a, cls.b, cls.c):
            n.running = False

    def test_1_holder_loads_its_release_and_serves_it(self):
        self.assertEqual(self.holder.updates.body["serial"], 7)
        self.assertEqual(self.holder.updates.state()["serves"], ["android", "linux"])
        self.assertIsNone(self.holder.updates.read_part(6, "linux", 0))     # other serial: nothing
        self.assertIsNone(self.holder.updates.read_part(7, "windows", 0))   # not in the release: nothing

    def test_2_desktop_gets_the_bundle_over_the_link_and_stages_it(self):
        self.assertTrue(wait(lambda: self.a.updates.loaded, 30), self.a.updates.error)
        self.assertFalse(self.a.updates.ready)   # loaded and checked; installed only on the user's tap
        self.a.update_api("/api/update/install", {})
        self.assertTrue(self.a.updates.ready, self.a.updates.error)
        ready = json.load(open(os.path.join(self.a.data_dir, "update", "ready.json")))
        self.assertEqual((ready["version"], ready["platform"], ready["serial"]), (2, "linux", 7))
        self.assertTrue(os.path.exists(os.path.join(ready["dir"], "mesh-code", "mesh", "node.py")))
        self.assertTrue(any("loaded over BYTE" in json.dumps(e) for e in self.a.events))

    def test_3_phone_gets_the_checked_apk(self):
        self.assertTrue(wait(lambda: self.b.updates.state()["downloaded"], 30), self.b.updates.error)
        self.assertEqual(update.UpdateState._sha(self.b.updates.apk_path),
                         json.loads(self.holder.updates.manifest["body"])["files"]["android"]["sha256"])

    def test_4_a_device_with_a_checked_file_serves_it_on(self):
        # LinuxC is linked only to LinuxA: it gets the bundle that LinuxA loaded and checked
        self.assertTrue(wait(lambda: self.c.updates.loaded, 40), self.c.updates.error)
        self.assertEqual(update.UpdateState._sha(os.path.join(self.c.data_dir, "update", "byte-linux-2.zip")), self.zip_sha)

    def test_5_a_wrong_file_is_rejected_and_deleted(self):
        s = update.UpdateState(None, RELEASE.id, app=1, platform="linux", start=START)
        s.offer(self.holder.updates.manifest)
        d = tempfile.mkdtemp()
        bad = os.path.join(d, "x.part")
        with open(bad, "wb") as f:
            f.write(b"\0" * json.loads(self.holder.updates.manifest["body"])["files"]["linux"]["size"])
        self.assertIsNone(s.accept(bad, d))
        self.assertIn("does not match", s.error)
        self.assertFalse(os.path.exists(bad))
        self.assertFalse(s.ready)

    def test_6_holder_with_a_changed_file_serves_nothing(self):
        d = tempfile.mkdtemp()
        shutil.copy(os.path.join(self.folder, "release", "byte-update.json"), d)
        with open(os.path.join(d, "byte-linux-2.zip"), "wb") as f:
            f.write(b"changed")
        s = update.UpdateState(None, RELEASE.id, app=2, platform="windows", start=START)
        s.load_release(d)
        self.assertIsNone(s.local_file("linux"))
        self.assertIsNone(s.read_part(7, "linux", 0))

class CheckNow(unittest.TestCase):
    """«Check now» (/api/update/check) on a device without update_url: no error for the normal case, the release holder
    reads its folder again (a release put there later is taken without a restart) and tells its neighbours; the state
    says whether the release names a file for this device (task e578, 12.12.2026: the apps stayed silent on old versions)."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.rel = os.path.join(self.folder, "release")
        os.makedirs(self.rel)
        import zipfile
        self.zp = os.path.join(self.rel, "byte-windows-3.zip")
        with zipfile.ZipFile(self.zp, "w") as z:
            z.writestr("byte-app.exe", os.urandom(500))

    def manifest(self, serial, latest, files):
        with open(os.path.join(self.rel, "byte-update.json"), "w") as f:
            json.dump(update.sign_manifest(RELEASE, serial, 1, 1, latest, files=files), f)

    def test_no_source_is_said_not_an_error_text_about_update_url(self):
        n = Node(make_config(self.folder, "Plain", 18699, update_pub=RELEASE.id, update_start=START, update_platform="windows"))
        st = n.update_check()
        self.assertFalse(st["available"])
        self.assertIn("no release known yet", st["error"])
        self.assertFalse(st["file"])

    def test_holder_reads_a_new_release_on_check_and_the_state_names_the_file(self):
        self.manifest(7, 2, {})
        holder = Node(make_config(self.folder, "Holder2", 18700, update_dir=self.rel, update_pub=RELEASE.id, update_start=START, update_platform="windows"))
        holder.updates.app = 2
        st = holder.update_check()
        self.assertEqual((st["latest"], st["available"], st["file"], st["error"]), (2, False, False, None))
        files = {"windows": {"url": "byte-windows-3.zip", "sha256": hashlib.sha256(open(self.zp, "rb").read()).hexdigest(),
                             "size": os.path.getsize(self.zp)}}
        self.manifest(8, 3, files)   # a newer release is put into the folder while the node runs
        st = holder.update_check()
        self.assertEqual((st["latest"], st["latest_name"], st["available"], st["file"], st["serves"]), (3, "0.3", True, True, ["windows"]))
        self.assertEqual((st["error"], st["staged"]), (None, True))   # behind its own release: staged from the folder at once
        self.manifest(5, 9, {})   # an older serial is never taken back
        self.assertEqual(holder.update_check()["latest"], 3)

    def test_holder_behind_its_own_release_stages_it_from_its_folder(self):
        import zipfile
        zp = os.path.join(self.rel, "byte-windows-4.zip")
        with zipfile.ZipFile(zp, "w") as z:
            z.writestr("byte-app.exe", os.urandom(2000))
            z.writestr("mesh-code/mesh/node.py", b"print('new')")
        self.manifest(9, 4, {"windows": {"url": "byte-windows-4.zip", "sha256": hashlib.sha256(open(zp, "rb").read()).hexdigest(),
                                         "size": os.path.getsize(zp)}})
        holder = Node(make_config(self.folder, "Holder3", 18701, update_dir=self.rel, update_pub=RELEASE.id, update_start=START, update_platform="windows"))
        holder.updates.app = 2
        st = holder.update_check()   # no neighbour at all: the holder's own folder is the source
        self.assertEqual((st["available"], st["staged"], st["error"]), (True, True, None))
        ready = json.load(open(os.path.join(holder.data_dir, "update", "ready.json")))
        self.assertEqual((ready["version"], ready["platform"], ready["serial"]), (4, "windows", 9))
        self.assertTrue(os.path.exists(os.path.join(ready["dir"], "mesh-code", "mesh", "node.py")))
        self.assertTrue(any("own release folder" in json.dumps(e) for e in holder.events))
