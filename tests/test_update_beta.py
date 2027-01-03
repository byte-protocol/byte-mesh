"""«Receive beta versions» (0.181, task de75; owner 31.12.2026 22:00). Replaces the two channels Stable/Test of 0.170.
- A version carries `channel` in its signed body: "beta" = a beta version (GitHub pre-release), absent / "stable" = a finished
  release. open_manifest reads it; a manifest without the field reads as stable, so nothing older changes; "test" (the word
  of 0.170-0.180 manifests) reads as beta.
- With the switch off (default) a device never takes a beta version as its target, however it came (GitHub or a BYTE
  neighbour): it stays «up to date», `beta_newer` names the beta version, the listing shows it with `beta` and `allowed` false.
- With the switch on it takes it as a plain target, at once. The switch is persisted; switching off drops a beta target.
- Migration: an update.json of 0.170-0.180 with `channel: test` comes over as beta on, `channel: stable` as off; config
  `update_channel: test` presets beta on, config `update_beta` presets it directly.
- The GitHub source: off `/releases/latest` (a 404 = «no stable release yet»), on the release list with pre-releases (drafts
  skipped, the newest release that carries byte-update.json).
- The node: POST /api/update/beta {"on": bool}, /api/update carries `beta`; the old route /api/update/channel is gone.
python -X utf8 -m unittest tests.test_update_beta -v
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


def beta_release(folder, serial, latest, channel="beta", key=FIRST):
    """A signed release like release(), but with the channel in the body."""
    m = release(folder, key=key, serial=serial, latest=latest)
    b = json.loads(m["body"])
    files = b["files"]
    m = update.sign_manifest(key, serial, 1, 1, latest, files=files, source=json.loads(m["body"]).get("source"), commit="abc1234",
                             channel=channel)
    with open(os.path.join(folder, "byte-update.json"), "w") as f:
        json.dump(m, f)
    return m


def legacy_test_release(folder, serial, latest, key=FIRST):
    """A manifest as a 0.170-0.180 build signed it: `channel: test` in the body (sign_manifest writes that word no more)."""
    m = release(folder, key=key, serial=serial, latest=latest)
    b = json.loads(m["body"])
    b["channel"] = "test"
    from mesh.crypto import canonical
    body = canonical(b).decode()
    return {"body": body, "sig": key.sign(b"BYTE-update|" + body.encode()), "pub": key.id}


class Manifest(unittest.TestCase):
    def test_beta_in_the_signed_body(self):
        d = tempfile.mkdtemp()
        try:
            m = beta_release(os.path.join(d, "t"), 2, 181)
            b = update.open_manifest(m)
            self.assertEqual((b["channel"], json.loads(m["body"])["channel"]), ("beta", "beta"))
            m2 = release(os.path.join(d, "s"), serial=1, latest=180)
            self.assertEqual(update.open_manifest(m2)["channel"], "stable")
            self.assertNotIn("channel", json.loads(m2["body"]))   # stable needs no field: older manifests read the same
            m3 = beta_release(os.path.join(d, "s2"), 1, 180, channel="stable")
            self.assertNotIn("channel", json.loads(m3["body"]))
            with self.assertRaises(ValueError):
                update.sign_manifest(FIRST, 1, 1, 1, 181, channel="nightly")
            with self.assertRaises(ValueError):
                update.sign_manifest(FIRST, 1, 1, 1, 181, channel="test")   # the old word is never written again
            # a body with a channel nobody knows is refused (tampering with the field breaks the signature anyway)
            bad = dict(m, body=m["body"].replace('"channel":"beta"', '"channel":"alpha"'))
            self.assertIsNone(update.open_manifest(bad))

    # the signed manifests of 0.170-0.180 say "test": they read as beta (a device keeps knowing those versions)
            old = legacy_test_release(os.path.join(d, "old"), 2, 175)
            self.assertEqual(json.loads(old["body"])["channel"], "test")
            self.assertEqual(update.open_manifest(old)["channel"], "beta")
        finally:
            shutil.rmtree(d, ignore_errors=True)


class Beta(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.m = beta_release(os.path.join(self.d, "rel"), 2, 181)
        self.vid = update.open_manifest(self.m)["id"]

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def state(self, folder=None, app=180):
        return update.UpdateState(folder, FIRST.id, app=app, platform="linux", start={FIRST.id: "first"})

    def test_off_ignores_a_beta_version_whichever_way_it_came(self):
        s = self.state()
        self.assertFalse(s.beta)
        self.assertTrue(s.offer(self.m))   # a neighbour's manifest: known, but never the target
        st = s.state()
        self.assertEqual((st["target"], st["available"], st["up_to_date"], st["newer"], st["beta"]), (None, False, True, None, False))
        self.assertEqual((st["beta_newer"]["latest"], st["beta_newer"]["name"], st["beta_newer"]["followed"]), (181, "0.181", True))
        v = st["versions"][0]
        self.assertEqual((v["beta"], v["allowed"], v["plain"], v["target"]), (True, False, True, False))
        self.assertNotIn("channel", st)
        self.assertNotIn("test_newer", st)
        self.assertFalse(s.may_install())
        s.set_auto("trusted")   # even «install by itself» installs nothing beta while the switch is off
        self.assertFalse(s.may_install())

    def test_on_takes_it_as_a_plain_target_at_once(self):
        d = os.path.join(self.d, "node")
        os.makedirs(d)
        s = self.state(d)
        s.offer(self.m)
        s.set_beta(True)
        st = s.state()
        self.assertEqual((st["beta"], st["target"], st["plain"], st["available"], st["beta_newer"]), (True, self.vid, True, True, None))
        self.assertEqual((st["versions"][0]["beta"], st["versions"][0]["allowed"]), (True, True))
        with open(os.path.join(d, "update.json"), encoding="utf-8") as f:
            saved = json.load(f)
        self.assertEqual(saved["beta"], True)
        self.assertNotIn("channel", saved)
        again = self.state(d)   # persisted across a restart
        self.assertEqual((again.beta, again.beta_set, again.target), (True, True, self.vid))
        again.set_beta(False)   # switched off: the beta target drops at once
        self.assertEqual((again.target, again.state()["up_to_date"], again.state()["beta_newer"]["latest"]), (None, True, 181))

    def test_a_stable_release_is_the_target_either_way(self):
        s = self.state()
        s.offer(self.m)
        stable = release(os.path.join(self.d, "s"), serial=3, latest=182)
        s.offer(stable)
        self.assertEqual(s.target, update.open_manifest(stable)["id"])
        s.set_beta(True)
        self.assertEqual(s.target, update.open_manifest(stable)["id"])   # the newer stable one wins with beta on too

    def test_a_beta_version_picked_by_hand_installs_with_the_switch_off_too(self):
        s = self.state()
        s.offer(self.m)
        s.choose(self.vid)   # the user's own decision after the app's note
        self.assertEqual(s.target, self.vid)

    def test_a_strangers_beta_version_stays_a_stranger(self):
        s = self.state()
        s.set_beta(True)
        s.offer(beta_release(os.path.join(self.d, "x"), 1, 183, key=STRANGER))
        st = s.state()
        self.assertIsNone(st["target"])
        self.assertEqual(st["versions"][0]["state"], "other")

    def test_a_legacy_test_version_counts_as_beta(self):
        s = self.state()
        old = legacy_test_release(os.path.join(self.d, "old"), 2, 181)
        s.offer(old)
        self.assertIsNone(s.target)   # off: not a target
        self.assertEqual(s.state()["versions"][0]["beta"], True)
        s.set_beta(True)
        self.assertEqual(s.target, update.open_manifest(old)["id"])


class Migration(unittest.TestCase):
    """A device of 0.170-0.180 wrote `channel` into update.json: Test becomes beta on, Stable stays off (owner: existing
    users on Test migrate to beta automatically)."""

    def file(self, extra):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "update.json"), "w", encoding="utf-8") as f:
            json.dump(dict({"v": 2, "follow": {}, "follow_source": "start", "chosen": None, "install": [], "skip": [], "auto": "off",
                            "gift": "everyone", "muted": [], "github": False, "retired": [], "retired_follow": {}, "versions": [], "rebuilds": []}, **extra), f)
        return d

    def test_test_channel_becomes_beta_on(self):
        s = update.UpdateState(self.file({"channel": "test"}), FIRST.id, app=180, platform="linux")
        self.assertEqual((s.beta, s.beta_set), (True, True))
        s.save()
        with open(s.path, encoding="utf-8") as f:
            saved = json.load(f)
        self.assertEqual(saved["beta"], True)
        self.assertNotIn("channel", saved)   # written in the new form, read once more as beta
        again = update.UpdateState(os.path.dirname(s.path), FIRST.id, app=180, platform="linux")
        self.assertEqual((again.beta, again.beta_set), (True, True))

    def test_stable_channel_stays_off_but_counts_as_chosen(self):
        s = update.UpdateState(self.file({"channel": "stable"}), FIRST.id, app=180, platform="linux")
        self.assertEqual((s.beta, s.beta_set), (False, True))

    def test_a_file_without_either_is_fresh(self):
        s = update.UpdateState(self.file({}), FIRST.id, app=180, platform="linux")
        self.assertEqual((s.beta, s.beta_set), (False, False))

    def test_beta_wins_over_a_stale_channel_field(self):
        s = update.UpdateState(self.file({"channel": "test", "beta": False}), FIRST.id, app=180, platform="linux")
        self.assertEqual((s.beta, s.beta_set), (False, True))


class GitHubBeta(unittest.TestCase):
    """A stand-in for api.github.com: only a pre-release exists (like before the network start)."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        root = cls.d
        cls.assets = os.path.join(root, "assets")
        cls.m = beta_release(cls.assets, 2, 181)
        cls.vid = update.open_manifest(cls.m)["id"]
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(cls.Handler, directory=root))
        cls.port = srv.server_address[1]
        cls.srv = srv
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        pre = {"tag_name": "v0.181", "prerelease": True, "draft": False, "assets": [
            {"name": n, "browser_download_url": f"http://127.0.0.1:{cls.port}/assets/{n}"} for n in sorted(os.listdir(cls.assets))]}
        draft = {"tag_name": "v0.182", "prerelease": True, "draft": True, "assets": []}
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

    def state(self, beta):
        s = update.UpdateState(None, FIRST.id, app=180, platform="linux", start={FIRST.id: "first"})
        s.github_api = f"http://127.0.0.1:{self.port}"
        s.set_github(True)
        s.set_beta(beta)
        return s

    def test_off_finds_no_release_and_installs_nothing(self):
        s = self.state(False)
        with self.assertRaises(ValueError):
            s.fetch_github()
        st = s.state()
        self.assertIn("no stable release yet", st["github"]["error"])
        self.assertIn("Receive beta versions", st["github"]["error"])
        self.assertEqual((st["target"], st["known_n"]), (None, 0))

    def test_on_finds_the_pre_release_loads_and_checks_it(self):
        s = self.state(True)
        base = s.fetch_github()
        self.assertTrue(base.endswith("/assets/"))
        st = s.state()
        self.assertEqual((st["target"], st["plain"], st["github"]["release"], st["github"]["prerelease"], st["github"]["error"]),
                         (self.vid, True, "v0.181", True, None))
        dest = os.path.join(self.d, "dl_" + str(time.time_ns()))
        got = s.download(base, dest)
        self.assertTrue(got and os.path.exists(got), got)
        self.assertTrue(s.state()["downloaded"] or s.state()["staged"])
        s.set_beta(False)   # switched off: the loaded beta version is no target any more
        self.assertIsNone(s.target)


class NodeApi(unittest.TestCase):
    def test_beta_api_and_config_presets(self):
        from mesh import node as node_mod
        from test_mesh import make_config
        d = tempfile.mkdtemp()
        try:
            cfg = make_config(d, "Solo", 18779, update_channel="test")   # the preset of a 0.170-0.180 config: beta on
            n = node_mod.Node(cfg)
            try:
                self.assertEqual((n.updates.beta, n.updates.beta_set), (True, False))
                st = n.update_api("/api/update/beta", {"on": False})
                self.assertEqual(st["beta"], False)
                st = n.update_api("/api/update/beta", {"on": True})
                self.assertEqual(st["beta"], True)
                with self.assertRaises(ValueError):
                    n.update_api("/api/update/beta", {"on": "yes"})
                with self.assertRaises(ValueError):
                    n.update_api("/api/update/channel", {"channel": "test"})   # the old route is gone
            finally:
                n.stop() if hasattr(n, "stop") else None
            again = update.UpdateState(os.path.join(d, "Solo"), FIRST.id, app=180, platform="linux")
            self.assertEqual((again.beta, again.beta_set), (True, True))
            fresh = update.UpdateState(os.path.join(d, "fresh"), FIRST.id, app=180, platform="linux")
            self.assertEqual((fresh.beta, fresh.beta_set), (False, False))   # the config preset applies only in the node
            n2 = node_mod.Node(make_config(d, "Direct", 18783, update_beta=True))
            try:
                self.assertEqual((n2.updates.beta, n2.updates.beta_set), (True, False))
            finally:
                n2.stop() if hasattr(n2, "stop") else None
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
    """Over HTTP (the way the app goes): POST /api/update/github and /api/update/beta are routed (0.172: since 0.168 the
    github switch answered 404 «unknown» over HTTP, only the direct method worked, so the app's switch did nothing)."""

    def test_github_and_beta_over_http(self):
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
                st = post("/api/update/beta", {"on": True})
                self.assertEqual(st["beta"], True)
                st = post("/api/update/beta", {"on": False})
                self.assertEqual(st["beta"], False)
                st = post("/api/update/github", {"on": True})
                self.assertTrue(st["github"]["on"])
                st = post("/api/update/github", {"on": False})
                self.assertFalse(st["github"]["on"])
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    post("/api/update/beta", {"on": "test"})
                self.assertEqual(cm.exception.code, 400)
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    post("/api/update/channel", {"channel": "test"})
                self.assertIn(cm.exception.code, (400, 404))
            finally:
                srv.shutdown()
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
