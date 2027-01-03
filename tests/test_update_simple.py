"""Simple updates (0.168, task 8e40; owner 31.12.2026 16:38: «either the app can install an update or it cannot»).

- The publishers that came with the build (start list) are trusted by themselves: their version is the target with a plain
  «Install» (`plain`), also on a device whose follow list is empty from a build before 0.168 (the phone that had chosen
  «nobody» on 0.138 and then saw «known, but nobody you follow checked it» for every release).
- «Follow nobody» and an unfollow of a shipped key are remembered (`muted`): such a key is NOT trusted, across builds.
  Following it again clears that.
- A stranger's version is never plain, never a target by itself (unchanged).
- The switch «install by itself» has a simple mode `trusted` = every plain version; `recommended` is unchanged.
- GitHub releases as a second source: off by default; switched on, the node asks the public API (stand-in server here) for the
  latest release, takes the asset byte-update.json like a manifest from a neighbour (signature), and loads the file of its
  platform from the release's assets (size and SHA-256 checked by download()). A tampered manifest is refused, the state
  names the error, the network way is untouched. `/api/update` carries `plain`, `github`, `muted`; `POST /api/update/github`.

python -X utf8 -m unittest tests.test_update_simple -v
"""
import functools
import hashlib
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh import update  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

FIRST, ANNA, STRANGER = SigningKey(), SigningKey(), SigningKey()
SRC = {"url": "source.tar", "sha256": "5" * 64, "size": 100}


def release(folder, key=FIRST, serial=1, latest=60):
    """A signed release: zip for linux + manifest, like a release folder or the assets of a GitHub release."""
    os.makedirs(folder, exist_ok=True)
    zp = os.path.join(folder, f"byte-linux-{latest}.zip")
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("byte-app", os.urandom(4096))
        z.writestr("mesh-code/mesh/node.py", b"print('new')")
    sha = hashlib.sha256(open(zp, "rb").read()).hexdigest()
    files = {"linux": {"url": os.path.basename(zp), "sha256": sha, "size": os.path.getsize(zp)}}
    m = update.sign_manifest(key, serial, 1, 1, latest, files=files, source=SRC, commit="abc1234")
    with open(os.path.join(folder, "byte-update.json"), "w") as f:
        json.dump(m, f)
    return m


class Trusted(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.m = release(os.path.join(self.d, "rel"))
        self.vid = update.open_manifest(self.m)["id"]

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def state(self, folder=None, start=None):
        return update.UpdateState(folder, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"} if start is None else start)

    def test_shipped_publisher_is_plain_install(self):
        s = self.state()
        s.offer(self.m)
        st = s.state()
        self.assertEqual((st["target"], st["trust"], st["plain"], st["available"]), (self.vid, "check", True, True))
        self.assertTrue(st["versions"][0]["plain"])
        self.assertEqual([f["id"] for f in st["follow"]], [FIRST.id])

    def test_legacy_file_with_an_empty_follow_list_trusts_the_build_list_again(self):
        # update.json of a build before 0.168 after «nobody»: follow {} and follow_source own, no «muted»
        d = os.path.join(self.d, "node")
        os.makedirs(d)
        with open(os.path.join(d, "update.json"), "w") as f:
            json.dump({"v": 2, "follow": {}, "follow_source": "own", "versions": [self.m]}, f)
        s = self.state(d)
        self.assertEqual(s.follow, {})
        self.assertEqual(set(s.followed()), {FIRST.id})   # the shipped key counts again
        st = s.state()
        self.assertEqual((st["target"], st["plain"], st["newer"]["followed"]), (self.vid, True, True))

    def test_follow_nobody_and_unfollow_mute_the_shipped_key_across_builds(self):
        d = os.path.join(self.d, "node")
        os.makedirs(d)
        s = self.state(d)
        s.offer(self.m)
        s.follow_nobody()
        st = s.state()
        self.assertEqual((st["target"], st["plain"], st["muted"], st["follow"]), (None, False, [FIRST.id], []))
        self.assertEqual(st["versions"][0]["state"], "other")
        again = self.state(d)   # a restart, same build
        self.assertEqual((again.followed(), again.muted), ({}, {FIRST.id}))
        again.set_follow(FIRST.id, True)   # followed again: the mute goes, the label comes from the build's list
        self.assertEqual((again.followed(), again.muted, again.target), ({FIRST.id: "first"}, set(), self.vid))
        again.set_follow(FIRST.id, False)   # an unfollow mutes a shipped key too
        self.assertEqual((again.followed(), again.muted, again.target), ({}, {FIRST.id}, None))

    def test_a_strangers_version_is_never_plain(self):
        s = self.state()
        s.offer(release(os.path.join(self.d, "x"), key=STRANGER, latest=61))
        st = s.state()
        self.assertIsNone(st["target"])
        self.assertFalse(st["plain"])
        self.assertEqual((st["versions"][0]["state"], st["versions"][0]["plain"]), ("other", False))

    def test_auto_trusted_installs_a_plain_version_by_itself(self):
        s = self.state()
        s.offer(self.m)
        self.assertFalse(s.may_install())
        s.set_auto("recommended")   # unchanged: needs a second followed builder
        self.assertFalse(s.may_install())
        s.set_auto("trusted")
        self.assertTrue(s.may_install())
        s.offer(release(os.path.join(self.d, "y"), key=STRANGER, latest=62))
        self.assertEqual(s.target, self.vid)   # the stranger's newer version changes nothing
        with self.assertRaises(ValueError):
            s.set_auto("anything")


class GitHubSource(unittest.TestCase):
    """A stand-in for api.github.com and the release assets on 127.0.0.1."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.assets = os.path.join(cls.d, "assets")
        cls.m = release(cls.assets)
        cls.vid = update.open_manifest(cls.m)["id"]
        root = cls.d
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(cls.Handler, directory=root))
        cls.port = srv.server_address[1]
        cls.srv = srv
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        rel = {"tag_name": "v0.60", "assets": [
            {"name": n, "browser_download_url": f"http://127.0.0.1:{cls.port}/assets/{n}"} for n in sorted(os.listdir(cls.assets))]}
        os.makedirs(os.path.join(root, "repos", "byte-protocol", "byte-app", "releases"))
        with open(os.path.join(root, "repos", "byte-protocol", "byte-app", "releases", "latest"), "w") as f:
            json.dump(rel, f)
        os.makedirs(os.path.join(root, "repos", "nobody", "empty", "releases"))
        with open(os.path.join(root, "repos", "nobody", "empty", "releases", "latest"), "w") as f:
            json.dump({"tag_name": "v1", "assets": []}, f)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.d, ignore_errors=True)

    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

    def state(self):
        s = update.UpdateState(None, FIRST.id, app=59, platform="linux", start={FIRST.id: "first"})
        s.github_api = f"http://127.0.0.1:{self.port}"
        return s

    def test_off_by_default_and_the_state_names_the_switch(self):
        s = self.state()
        st = s.state()["github"]
        self.assertEqual((st["on"], st["repo"], st["checked"], st["release"]), (False, update.DEFAULT_GITHUB_REPO, None, None))

    def test_release_manifest_is_taken_and_the_file_loaded_from_the_assets(self):
        s = self.state()
        s.set_github(True)
        base = s.fetch_github()
        self.assertEqual(base, f"http://127.0.0.1:{self.port}/assets/")
        st = s.state()
        self.assertEqual((st["target"], st["plain"], st["github"]["release"], st["github"]["error"]), (self.vid, True, "v0.60", None))
        out = os.path.join(self.d, "out")
        final = s.download(base, out)
        self.assertTrue(final and os.path.exists(final) and final.endswith("byte-linux-60.zip"))
        self.assertTrue(st["github"]["checked"])

    def test_a_release_without_the_manifest_or_a_tampered_one_is_refused(self):
        s = self.state()
        s.github_repo = "nobody/empty"
        with self.assertRaises(ValueError):
            s.fetch_github()
        self.assertIn("no byte-update.json", s.state()["github"]["error"])
        self.assertIsNone(s.target)
        bad = dict(self.m, sig="0" * 128)
        broken = os.path.join(self.d, "broken")
        os.makedirs(os.path.join(broken, "repos", "x", "y", "releases"), exist_ok=True)
        with open(os.path.join(broken, "byte-update.json"), "w") as f:
            json.dump(bad, f)
        with open(os.path.join(self.d, "repos", "x_y_latest.json"), "w") as f:
            json.dump({}, f)
        # the stand-in serves the tampered manifest under another repository
        os.makedirs(os.path.join(self.d, "repos", "x", "y", "releases"), exist_ok=True)
        with open(os.path.join(self.d, "repos", "x", "y", "releases", "latest"), "w") as f:
            json.dump({"tag_name": "v9", "assets": [{"name": "byte-update.json", "browser_download_url": f"http://127.0.0.1:{self.port}/broken/byte-update.json"}]}, f)
        s.github_repo = "x/y"
        with self.assertRaises(ValueError):
            s.fetch_github()
        self.assertIn("bad signature", s.state()["github"]["error"])
        self.assertIsNone(s.target)
        s.github_repo = "not a repo"
        with self.assertRaises(ValueError):
            s.fetch_github()

    def test_a_strangers_release_on_github_is_not_checked(self):
        s = self.state()
        other = os.path.join(self.d, "other")
        release(other, key=STRANGER, latest=61)
        os.makedirs(os.path.join(self.d, "repos", "someone", "fork", "releases"), exist_ok=True)
        with open(os.path.join(self.d, "repos", "someone", "fork", "releases", "latest"), "w") as f:
            json.dump({"tag_name": "v0.61", "assets": [{"name": "byte-update.json", "browser_download_url": f"http://127.0.0.1:{self.port}/other/byte-update.json"}]}, f)
        s.github_repo = "someone/fork"
        s.fetch_github()
        st = s.state()
        self.assertIsNone(st["target"])
        self.assertEqual(st["versions"][0]["state"], "other")


class NodeApi(unittest.TestCase):
    """The node: /api/update carries the new fields, POST /api/update/github switches and asks at once, a device without any
    source still says «no release known yet» only when it really heard nothing."""

    def test_update_api_github_switch(self):
        from mesh.node import Node
        from test_mesh import make_config
        d = tempfile.mkdtemp()
        try:
            cfg = make_config(d, "Solo", 18777, update_github="byte-protocol/byte-app")
            n = Node(cfg)
            st = n.updates.state()
            self.assertIn("plain", st)
            self.assertEqual(st["github"]["on"], False)
            n.updates.github_api = "http://127.0.0.1:9"   # nothing listens: the error lands in github_last, not in error
            st = n.update_api("/api/update/github", {"on": True})
            self.assertTrue(st["github"]["on"])
            import time
            t0 = time.time()
            while time.time() - t0 < 10 and not n.updates.github_last.get("error"):
                time.sleep(0.1)
            self.assertTrue(n.updates.github_last.get("error"))
            st = n.update_api("/api/update/github", {"on": False})
            self.assertFalse(st["github"]["on"])
            again = update.UpdateState(n.data_dir, FIRST.id, app=59, platform="linux", start={})
            self.assertFalse(again.github_on)   # the switch is persisted
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
