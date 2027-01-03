"""Mobile data budget: bytes over the way "mobile" are counted per calendar month, the route pauses at the limit,
a new month / a higher limit / "No limit" (0) lifts the pause, the count survives a restart.

python -m unittest tests.test_mobile_limit -v
"""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nearby  # noqa: E402

MB = 1048576


class FakeLink:
    def __init__(self, nid):
        self.id, self.open, self.bytes_in, self.bytes_out, self.kind, self.address, self.since = nid, True, 0, 0, "internet", "x:1", time.time()

    def close(self):
        self.open = False


class FakeNode:
    def __init__(self, folder):
        self.data_dir, self.cfg, self.links, self.running, self.events = folder, {}, {}, True, []

    def event(self, kind, text, **kw):
        self.events.append(text)


def day(y, m, d):
    return time.mktime((y, m, d, 12, 0, 0, 0, 0, -1))


class MobileLimit(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.node = FakeNode(self.folder)
        self.now = day(2026, 12, 11)
        self.nb = self.make()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def make(self):
        nb = nearby.Nearby(self.node, drivers={"mobile": nearby.ExternalDriver("mobile")})
        nb.clock = lambda: self.now
        nb.used_month = nb.used_month if nb.used_bytes else nb.month_key()
        return nb

    def link(self, nid="m1", way="mobile"):
        l = FakeLink(nid)
        self.node.links[nid] = l
        self.nb.mine[nid] = way
        return l

    def test_counts_sent_and_received_of_mobile_links_only(self):
        a, b = self.link("m1"), self.link("w1", "wifi")
        a.bytes_in, a.bytes_out, b.bytes_in = 3 * MB, 1 * MB, 50 * MB
        self.nb.count_mobile()
        self.assertEqual(self.nb.used_bytes, 4 * MB)
        a.bytes_in += MB
        self.nb.count_mobile()
        self.nb.count_mobile()   # nothing new: nothing added twice
        self.assertEqual(self.nb.used_bytes, 5 * MB)

    def test_pauses_at_limit_and_drops_the_link(self):
        self.nb.set_allowed(["wifi", "mobile"], 100)
        a = self.link()
        a.bytes_in = 99 * MB
        self.nb.count_mobile()
        self.assertFalse(self.nb.mobile_paused())
        a.bytes_in = 100 * MB
        self.assertTrue(self.nb.count_mobile())
        self.nb._enforce()
        self.assertFalse(a.open)
        self.assertNotIn("m1", self.nb.mine)
        self.assertIn("mobile", self.nb.allowed)            # the owner's switch stays on, the route is only paused
        self.assertNotIn("mobile", self.nb._active_ways())
        st = self.nb.state()["mobile"]
        self.assertTrue(st["paused"])
        self.assertEqual((st["limit_mb"], st["used_mb"], st["until"]), (100, 100.0, "2027-01-01"))
        self.assertTrue(any("limit reached" in e for e in self.node.events))

    def test_paused_route_is_not_chosen_for_dialing(self):
        self.nb.set_allowed(["mobile"], 100)
        e = {"ways": {"mobile": {"host": "198.51.100.4", "port": 8477, "seen": time.time(), "signal": 50}}, "wfail": {}, "wretry": {}, "attempts": 0, "fails": 0}
        self.assertIsNotNone(self.nb._best_way(e))
        self.nb.used_bytes = 100 * MB
        self.assertIsNone(self.nb._best_way(e))

    def test_raising_the_limit_lifts_the_pause(self):
        self.nb.set_allowed(["mobile"], 100)
        self.nb.used_bytes = 150 * MB
        self.assertTrue(self.nb.mobile_paused())
        self.nb.set_allowed(["mobile"], 500)
        self.assertFalse(self.nb.mobile_paused())
        self.assertFalse(self.nb.count_mobile())
        self.assertIsNone(self.nb.state()["mobile"]["until"])

    def test_no_limit_never_blocks(self):
        self.nb.set_allowed(["mobile"], 100)
        self.nb.used_bytes = 10 ** 13
        self.assertTrue(self.nb.mobile_paused())
        self.nb.set_allowed(["mobile"], 0)
        self.assertFalse(self.nb.mobile_paused())
        a = self.link()
        a.bytes_in = 10 ** 13
        self.nb.count_mobile()
        self.nb._enforce()
        self.assertTrue(a.open)
        self.assertIn("mobile", self.nb.allowed)

    def test_new_month_resets_the_count_and_lifts_the_pause(self):
        self.nb.set_allowed(["mobile"], 100)
        self.nb.used_bytes = 120 * MB
        self.assertTrue(self.nb.mobile_paused())
        self.now = day(2027, 1, 1)
        self.assertFalse(self.nb.mobile_paused())
        self.assertEqual((self.nb.used_bytes, self.nb.used_month), (0, "2027-01"))

    def test_count_survives_a_restart_but_not_a_month_change(self):
        self.nb.set_allowed(["mobile"], 2000)
        a = self.link()
        a.bytes_out = 7 * MB
        self.nb.count_mobile()
        self.nb._save()
        again = self.make()
        self.assertEqual((again.limit_mb, again.used_bytes, again.used_month), (2000, 7 * MB, "2026-12"))
        self.now = day(2027, 2, 3)
        self.assertEqual(self.make().state()["mobile"]["used_mb"], 0.0)

    def test_dropped_link_still_counts_its_last_bytes(self):
        a = self.link()
        a.bytes_in = MB
        self.nb.count_mobile()
        a.bytes_in = 3 * MB
        self.nb._drop("m1")
        self.assertEqual(self.nb.used_bytes, 3 * MB)


if __name__ == "__main__":
    unittest.main()
