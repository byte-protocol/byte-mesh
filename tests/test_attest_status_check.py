"""tools/attest_status_check.py: the revocation snapshot against Google's live list (release row R21, run 27).

python -I -X utf8 -m unittest discover -s tests -t . -p test_attest_status_check.py
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools import attest_status_check as chk  # noqa: E402


class Compare(unittest.TestCase):
    def test_1_missing_and_dropped(self):
        snap = {"entries": {"0abc": {"status": "REVOKED"}, "dead": {"status": "REVOKED"}}}
        live = {"entries": {"abc": {"status": "REVOKED"}, "f00d": {"status": "REVOKED", "reason": "KEY_COMPROMISE"}}}
        r = chk.compare(snap, live)
        self.assertEqual(list(r["missing"]), ["f00d"])          # leading zero is the same serial
        self.assertEqual(r["dropped_by_google"], 1)              # «dead» stays here, is only counted

    def test_2_exit_codes_on_the_real_snapshot(self):
        snap = json.load(open(chk.SNAPSHOT, encoding="utf-8"))
        with tempfile.TemporaryDirectory() as d:
            same = os.path.join(d, "same.json")
            json.dump(snap, open(same, "w", encoding="utf-8"))
            self.assertEqual(chk.main(["--live", same]), 0)
            more = os.path.join(d, "more.json")
            json.dump({"entries": dict(chk.entries(snap), ffffffffffff={"status": "REVOKED"})}, open(more, "w", encoding="utf-8"))
            self.assertEqual(chk.main(["--live", more]), 1)
            bad = os.path.join(d, "bad.json")
            open(bad, "w", encoding="utf-8").write("[]")
            self.assertEqual(chk.main(["--live", bad]), 2)


if __name__ == "__main__":
    unittest.main()
