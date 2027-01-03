"""The release checklist parses: unique ids R01.., one state each, the percent follows the rows."""
import importlib.util
import os
import unittest

_p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "release_progress.py")
_s = importlib.util.spec_from_file_location("release_progress", _p)
rp = importlib.util.module_from_spec(_s)
_s.loader.exec_module(rp)


class ReleaseProgress(unittest.TestCase):
    def test_doc_rows(self):
        r = rp.rows()
        ids = [x[0] for x in r]
        self.assertGreaterEqual(len(r), 30)
        self.assertEqual(len(ids), len(set(ids)), "ids unique")
        self.assertEqual(ids, sorted(ids), "ids in order")

    def test_percent(self):
        t = "| R01 | a | ✅ | e | n |\n| R02 | b | 🔧 | e | n |\n| R03 | c | ❌ | e | n |\n| R04 | d | ✅ | e | n |\n"
        p = rp.progress(t)
        self.assertEqual((p["rows"], p["done"], p["partly"], p["missing"]), (4, 2, 1, 1))
        self.assertEqual(p["percent"], 62.5)
        self.assertEqual(p["open"], ["R02", "R03"])


if __name__ == "__main__":
    unittest.main()


