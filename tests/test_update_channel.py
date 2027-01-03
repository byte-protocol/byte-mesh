"""Update channels (0.170, task 1084; owner 31.12.2026 17:12).
- A version carries `channel` in its signed body: "test" = a test version (GitHub pre-release), absent / "stable" = a finished
  release. open_manifest reads it; a manifest without the field reads as stable, so nothing older changes.
- A device on "stable" (default) never takes a test version as its target, however it came (GitHub or a BYTE neighbour): it
  stays «up to date», `test_newer` names the test version, the listing shows it with `test` and `in_channel` false.
- A device on "test" takes it as a plain target. The channel is persisted; switching back drops a test target at once.
- The GitHub source: on "stable" `/releases/latest` (a 404 = «no stable release yet»), on "test" the release list with
  pre-releases (drafts skipped, the newest release that carries byte-update.json).
- The node: POST /api/update/channel, config `update_channel` presets a device that never chose, /api/update carries `channel`.
python -X utf8 -m unittest tests.test_update_channel -v
"""
import functools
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
from mesh.crypto import SigningKey  # noqa: E402
from test_update_simple import FIRST, release  # noqa: E402

STRANGER = SigningKey()


def test_release(folder, serial, latest, channel="test", key=FIRST):
    """A signed release like release(), but with the channel in the body."""
    m = release(folder, key=key, serial=serial, latest=latest)
    b = json.loads(m["body"])
    files = b["files"]
    m = update.sign_manifest(key, serial, 1, 1, latest, files=files, source=json.loads(m["body"]).get("source"), commit="abc1234",
                             channel=channel)
    with open(os.path.join(folder, "byte-update.json"), "w") as f:
        json.dump(m, f)
    return m


class Manifest(unittest.TestCase):
    def test_channel_in_the_signed_body(self):
        d = tempfile.mkdtemp()
        try:
            m = test_release(os.path.join(d, "t"), 2, 170)
            b = update.open_manifest(m)
            self.assertEqual((b["channel"], json.loads(m["body"])["channel"]), ("test", "test"))
            m2 = release(os.path.join(d, "s"), serial=1, latest=169)
            self.assertEqual(update.open_manifest(m2)["channel"], "stable")
            self.assertNotIn("channel", json.loads(m2["body"]))   # stable needs no field: older manifests read the same
            m3 = test_release(os.path.join(d, "s2"), 1, 169, channel="stable")
            self.assertNotIn("channel", json.loads(m3["body"]))
            with self.assertRaises(ValueError):
                update.sign_manifest(FIRST, 1, 1, 1, 170, channel="nightly")
            # a body with a channel nobody knows is refused (tampering with the field breaks the signature anyway)
            bad = dict(m, body=m["body"].replace('"channel":"test"', '"channel":"beta"'))
            self.assertIsNone(update.open_manifest(bad))
        finally:
            shutil.rmtree(d, ignore_errors=True)


class Channels(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.m = test_release(os.path.join(self.d, "rel"), 2, 170)
        self.vid = update.open_manifest(self.m)["id"]

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def state(self, folder=None, app=169):
        return update.UpdateState(folder, FIRST.id, app=app, platform="linux", start={FIRST.id: "first"})

    def test_stable_ignores_a_test_version_whichever_way_it_came(self):
        s = self.state()
        self.assertEqual(s.channel, "stable")
        self.assertTrue(s.offer(self.m))   # a neighbour's manifest: known, but never the target
        st = s.state()
        self.assertEqual((st["target"], st["available"], st["up_to_date"], st["newer"]), (None, False, True, None))
        self.assertEqual((st["test_newer"]["latest"], st["test_newer"]["name"], st["test_newer"]["followed"]), (170, "0.170", True))
        v = st["versions"][0]
        self.assertEqual((v["test"], v["in_channel"], v["plain"], v["target"]), (True, False, True, False))
        self.assertFalse(s.may_install())
        s.set_auto("trusted")   # even «install by itself» installs nothing from the other channel
        self.assertFalse(s.may_install())

    def test_test_channel_takes_it_as_a_plain_target(self):
        d = os.path.join(self.d, "node")
        os.makedirs(d)
        s = self.state(d)
        s.offer(self.m)
        s.set_channel("test")
        st = s.state()
        self.assertEqual((st["channel"], st["target"], st["plain"], st["available"], st["test_newer"]), ("test", self.vid, True, True, None))
        self.assertEqual((st["versions"][0]["test"], st["versions"][0]["in_channel"]), (True, True))
        again = self.state(d)   # persisted across a restart
        self.assertEqual((again.channel, again.channel_set, again.target), ("test", True, self.vid))
        again.set_channel("stable")   # back on stable: the test target drops at once
        self.assertEqual((again.target, again.state()["up_to_date"], again.state()["test_newer"]["latest"]), (None, True, 170))
        with self.assertRaises(ValueError):
            again.set_channel("beta")

    def test_a_stable_release_is_the_target_on_both_channels(self):
        s = self.state()
        s.offer(self.m)
        stable = release(os.path.join(self.d, "s"), serial=3, latest=171)
        s.offer(stable)
        self.assertEqual(s.target, update.open_manifest(stable)["id"])
        s.set_channel("test")
        self.assertEqual(s.target, update.open_manifest(stable)["id"])   # the newer stable one wins on test too

    def test_a_test_version_picked_by_hand_installs_on_stable_too(self):
        s = self.state()
        s.offer(self.m)
        s.choose(self.vid)   # the user's own decision after the app's note
        self.assertEqual(s.target, self.vid)

    def test_a_strangers_test_version_stays_a_stranger(self):
        s = self.state()
        s.set_channel("test")
        s.offer(test_release(os.path.join(self.d, "x"), 1, 172, key=STRANGER))
        st = s.state()
        self.assertIsNone(st["target"])
        self.assertEqual(st["versions"][0]["state"], "other")


class GitHubChannels(unittest.TestCase):
    """A stand-in for api.github.com: only a pre-release exists (like before the network start)."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        root = cls.d
        cls.assets = os.path.join(root, "assets")
        cls.m = test_release(cls.assets, 2, 170)
        cls.vid = update.open_manifest(cls.m)["id"]
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(cls.Handler, directory=root))
        cls.port = srv.server_address[1]
        cls.srv = srv
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        pre = {"tag_name": "v0.170", "prerelease": True, "draft": False, "assets": [
            {"name": n, "browser_download_url": f"http://127.0.0.1:{cls.port}/assets/{n}"} for n in sorted(os.listdir(cls.assets))]}
        draft = {"tag_name": "v0.171", "prerelease": True, "draft": True, "assets": []}
        rel = os.path.join(root, "repos", "byte-protocol", "byte-app", "releases")
        os.makedirs(rel)
        with open(os.path.join(rel, "index.json"), "w") as f:   # the list; the handler serves it for "releases?per_page=10"
            json.dump([draft, pre], f)
        # no "latest": GitHub answers 404 when only pre-releases exist

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.d, ignore_errors=True)

    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.endswith("/releases?per_page=10"):
                self.path = self.path.split("?")[0] + "/index.json"
            return super().do_GET()

    def state(self, channel):
        s = update.UpdateState(None, FIRST.id, app=169, platform="linux", start={FIRST.id: "first"})
        s.github_api = f"http://127.0.0.1:{self.port}"
        s.set_github(True)
        s.set_channel(channel)
        return s

    def test_stable_finds_no_release_and_installs_nothing(self):
        s = self.state("stable")
        with self.assertRaises(ValueError):
            s.fetch_github()
        st = s.state()
        self.assertIn("no stable release yet", st["github"]["error"])
        self.assertEqual((st["target"], st["known_n"]), (None, 0))

    def test_test_finds_the_pre_release_loads_and_checks_it(self):
        s = self.state("test")
        base = s.fetch_github()
        self.assertTrue(base.endswith("/assets/"))
        st = s.state()
        self.assertEqual((st["target"], st["plain"], st["github"]["release"], st["github"]["prerelease"], st["github"]["error"]),
                         (self.vid, True, "v0.170", True, None))
        dest = os.path.join(self.d, "dl_" + str(time.time_ns()))
        got = s.download(base, dest)
        self.assertTrue(got and os.path.exists(got), got)
        self.assertTrue(s.state()["downloaded"] or s.state()["staged"])
        s.set_channel("stable")   # back on stable: the loaded test version is no target any more
        self.assertIsNone(s.target)


class NodeApi(unittest.TestCase):
    def test_channel_api_and_config_preset(self):
        from mesh import node as node_mod
        from test_mesh import make_config
        d = tempfile.mkdtemp()
        try:
            cfg = make_config(d, "Solo", 18779, update_channel="test")
            n = node_mod.Node(cfg)
            try:
                st = n.update_api("/api/update/channel", {"channel": "stable"})
                self.assertEqual(st["channel"], "stable")
                st = n.update_api("/api/update/channel", {"channel": "test"})
                self.assertEqual(st["channel"], "test")
                with self.assertRaises(ValueError):
                    n.update_api("/api/update/channel", {"channel": "x"})
            finally:
                n.stop() if hasattr(n, "stop") else None
            again = update.UpdateState(os.path.join(d, "Solo"), FIRST.id, app=169, platform="linux")
            self.assertEqual((again.channel, again.channel_set), ("test", True))
            fresh = update.UpdateState(os.path.join(d, "fresh"), FIRST.id, app=169, platform="linux")
            self.assertEqual((fresh.channel, fresh.channel_set), ("stable", False))   # the config preset applies only in the node
        finally:
            shutil.rmtree(d, ignore_errors=True)


class Tls(unittest.TestCase):
    def test_https_uses_the_shipped_roots(self):
        """The Android app's Python has no system store: the GitHub check must use the shipped bundle (0.173)."""
        ctx = update._ssl()
        self.assertIsNotNone(ctx)
        from mesh.internet_exit import ca_count
        self.assertGreater(ca_count(ctx), 50)


class NodeHttp(unittest.TestCase):
    """Over HTTP (the way the app goes): POST /api/update/github and /api/update/channel are routed (0.172; since 0.168 the
    github switch answered 404 «unknown» over HTTP, only the direct method worked, so the app's switch did nothing)."""

    def test_github_and_channel_over_http(self):
        import urllib.error
        import urllib.request
        from mesh import node as node_mod
        from mesh.node import app_server
        from test_mesh import make_config
        d = tempfile.mkdtemp()
        try:
            n = node_mod.Node(make_config(d, "Http", 18781))
            n.updates.github_api = "http://127.0.0.1:9"   # nothing listens: the switch must still be taken
            srv = app_server(n)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                def post(path, body):
                    r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", data=json.dumps(body).encode(),
                                               method="POST", headers={"X-Byte-Token": "t", "Content-Type": "application/json"})
                    return json.loads(urllib.request.urlopen(r, timeout=20).read())
                st = post("/api/update/channel", {"channel": "test"})
                self.assertEqual(st["channel"], "test")
                st = post("/api/update/github", {"on": True})
                self.assertTrue(st["github"]["on"])
                st = post("/api/update/github", {"on": False})
                self.assertFalse(st["github"]["on"])
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    post("/api/update/channel", {"channel": "beta"})
                self.assertEqual(cm.exception.code, 400)
            finally:
                srv.shutdown()
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
