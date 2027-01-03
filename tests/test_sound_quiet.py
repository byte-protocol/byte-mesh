"""Sound way: while a link exists no sound search, at most one every SOUND_QUIET_EVERY seconds (no radio, no audio)."""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from mesh import nearby  # noqa: E402


class Link:
    open = True
    kind = nearby.WAYS["sound"][1]      # a sound link: other ways have nothing (sound is the last way out)


class Node:
    def __init__(self, d):
        self.data_dir, self.cfg, self.links, self.running = d, {"nearby": {"allowed": ["sound", "lan"]}}, {}, True

    def event(self, *a):
        pass


class SoundQuiet(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.node = Node(self.dir.name)
        snd = nearby.ExternalDriver("sound")
        snd.report(True, "ready", [])          # as if a platform sound modem reported
        self.nb = nearby.Nearby(self.node, drivers={"sound": snd})
        self.nb._other_t = time.time() - nearby.SOUND_LAST_RESORT_S - 1   # no other way since long: sound may search

    def tearDown(self):
        self.dir.cleanup()

    def test_no_link_sound_is_scanned(self):
        self.assertIn("sound", self.nb._active_ways())

    def test_with_link_only_rarely(self):
        self.node.links = {"x": Link()}
        self.nb.last_scan["sound"] = time.time()
        self.assertNotIn("sound", self.nb._active_ways())
        self.nb.last_scan["sound"] = time.time() - nearby.SOUND_QUIET_EVERY - 1
        self.assertIn("sound", self.nb._active_ways())

    def test_pc_without_sound_modem_never_scans_sound(self):
        nb = nearby.Nearby(self.node, drivers={"sound": nearby.ExternalDriver("sound")})
        self.assertNotIn("sound", nb._active_ways())   # nothing reports a sound driver: absent, no search


if __name__ == "__main__":
    unittest.main()
