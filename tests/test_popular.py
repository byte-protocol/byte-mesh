"""Tests: anonymous domain counter (threshold, privacy of what is stored, merging, hostile input). Offline.

python -m unittest tests.test_popular -v
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import popular  # noqa: E402


class PopularTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "popular.json")

    def test_domain_of(self):
        self.assertEqual(popular.domain_of("https://www.Wikipedia.org/wiki/K\u00f6ln?x=1"), "wikipedia.org")
        for bad in ("http://127.0.0.1/", "http://localhost/", "http://192.168.0.1:8080/", "http://printer.local/",
                    "ftp://", "not a url", "https://intranet/"):
            self.assertIsNone(popular.domain_of(bad), bad)

    def test_threshold_and_nothing_below(self):
        p = popular.Popular(self.path)
        for _ in range(4):
            p.count("https://example.org/a")
        self.assertEqual(p.published(), [])
        p.count("https://example.org/b")
        self.assertEqual(p.published(), [["example.org", 5]])

    def test_stored_data_has_no_url_or_user(self):
        p = popular.Popular(self.path)
        p.count("https://example.org/secret/path?token=abc&user=bob")
        raw = open(self.path, encoding="utf-8").read()
        for x in ("secret", "token", "bob", "https", ":"):
            self.assertNotIn(x, raw.replace('":', "").replace(", ", ""))
        day, m = next(iter(json.loads(raw).items()))
        self.assertRegex(day, r"^\d{4}-\d\d-\d\d$")   # only the day, no time of day
        self.assertEqual(m, {"example.org": 1})

    def test_reload_and_window(self):
        p = popular.Popular(self.path)
        for _ in range(6):
            p.count("https://example.org/")
        self.assertEqual(popular.Popular(self.path).published(), [["example.org", 6]])
        json.dump({"2001-01-01": {"old.example": 99}}, open(self.path, "w"))
        self.assertEqual(popular.Popular(self.path).published(), [])

    def test_merge_sums_and_threshold(self):
        r = popular.merge([[["a.example", 5], ["b.example", 7]], [["a.example", 6]], [["c.example", 2]]])
        self.assertEqual(r, [{"domain": "a.example", "calls": 11}, {"domain": "b.example", "calls": 7}])
        self.assertEqual(popular.merge([]), [])
        self.assertEqual(popular.merge([None, "x", [["a.example", 3]]]), [])

    def test_hostile_input(self):
        evil = [["evil.example", 10 ** 9], ["javascript:alert(1)", 50], ["<b>x.example</b>", 50], [None, 9],
                ["ok.example", True], ["fine.example", 5, "extra"], "text", ["a.example", -5]]
        r = popular.merge([evil])
        self.assertEqual(r, [{"domain": "evil.example", "calls": popular.PER_EXIT_CAP}])
        self.assertLessEqual(len(popular.clean([["d%d.example" % i, 9] for i in range(100)])), popular.TOP)


if __name__ == "__main__":
    unittest.main()
