"""tools/run_suite.py: one command for the whole suite with a time limit (release checklist R07)."""
import importlib.util
import io
import json
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "run_suite", Path(__file__).resolve().parent.parent / "tools" / "run_suite.py")
run_suite = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(run_suite)

GREEN = """
import unittest
class T(unittest.TestCase):
    def test_a(self): pass
    def test_b(self): pass
"""
RED = """
import unittest
class T(unittest.TestCase):
    def test_a(self): self.assertEqual(1, 2)
    def test_b(self): pass
"""
HANG = """
import time, unittest
class T(unittest.TestCase):
    def test_a(self): time.sleep(60)
"""
# red on the first run, green on the second: a marker file next to the module
FLAKY = """
import unittest
from pathlib import Path
MARK = Path(__file__).with_suffix(".ran")
class T(unittest.TestCase):
    def test_a(self):
        first = not MARK.exists()
        MARK.write_text("x")
        self.assertFalse(first, "red the first time")
"""
BROKEN = "import no_such_module_anywhere_31\n"


class RunSuite(unittest.TestCase):
    def lab(self, **mods):
        d = Path(tempfile.mkdtemp(prefix="run_suite_"))
        t = d / "tests"
        t.mkdir()
        (t / "__init__.py").write_text("")
        for name, src in mods.items():
            (t / f"test_{name}.py").write_text(textwrap.dedent(src))
        return d

    def run_main(self, d, *args):
        out = io.StringIO()
        js = d / "summary.json"
        with redirect_stdout(out):
            code = run_suite.main(["--top", str(d), "--json", str(js), *args])
        return code, out.getvalue(), json.loads(js.read_text()) if js.exists() else None

    def test_all_green_is_exit_0(self):
        code, out, js = self.run_main(self.lab(one=GREEN, two=GREEN))
        self.assertEqual(code, 0, out)
        self.assertEqual(js["tests"], 4)
        self.assertEqual([m["state"] for m in js["modules"]], ["ok", "ok"])

    def test_a_red_module_is_exit_1_and_named(self):
        code, out, js = self.run_main(self.lab(one=GREEN, two=RED))
        self.assertEqual(code, 1)
        self.assertIn("RED test_two.py", out)
        self.assertIn("FAIL: test_a", out)
        red = [m for m in js["modules"] if m["module"] == "test_two.py"][0]
        self.assertEqual((red["state"], red["failures"]), ("RED", 1))

    def test_an_import_error_is_red(self):
        code, out, _ = self.run_main(self.lab(broken=BROKEN))
        self.assertEqual(code, 1, out)

    def test_a_hanging_module_stops_at_its_limit_and_the_rest_runs(self):
        code, out, js = self.run_main(self.lab(a_hang=HANG, b_ok=GREEN),
                                      "--module-limit", "5", "--no-repeat")
        self.assertEqual(code, 1)
        states = {m["module"]: m["state"] for m in js["modules"]}
        self.assertEqual(states, {"test_a_hang.py": "TIMEOUT", "test_b_ok.py": "ok"})
        hang = [m for m in js["modules"] if m["module"] == "test_a_hang.py"][0]
        self.assertLess(hang["seconds"], 30)

    def test_flaky_is_listed_and_fails_only_under_strict(self):
        code, out, js = self.run_main(self.lab(flaky=FLAKY))
        self.assertEqual(code, 0, out)
        self.assertIn("flaky test_flaky.py", out)
        self.assertEqual(js["modules"][0]["state"], "flaky")
        self.assertEqual(js["modules"][0]["first_run"]["failures"], 1)
        code, out, _ = self.run_main(self.lab(flaky=FLAKY), "--strict")
        self.assertEqual(code, 1, out)

    def test_log_dir_keeps_the_red_first_run_of_a_flaky_module(self):
        d = self.lab(flaky=FLAKY, ok=GREEN)
        code, out, _ = self.run_main(d, "--log-dir", str(d / "logs"))
        self.assertEqual(code, 0, out)
        logs = sorted(x.name for x in (d / "logs").iterdir())
        self.assertEqual(logs, ["test_flaky.py.1.log"])
        self.assertIn("red the first time", (d / "logs" / logs[0]).read_text(encoding="utf-8"))

    def test_total_limit_is_exit_2_and_names_what_did_not_run(self):
        code, out, js = self.run_main(self.lab(a_hang=HANG, b_ok=GREEN),
                                      "--total-limit", "3", "--no-repeat")
        self.assertEqual(code, 2, out)
        self.assertEqual(js["not_run"], ["test_b_ok.py"])

    def test_no_module_is_exit_3(self):
        code, _, _ = self.run_main(self.lab(one=GREEN), "-k", "nothing_matches")
        self.assertEqual(code, 3)

    def test_parse_reads_the_unittest_summary(self):
        self.assertEqual(run_suite.parse("Ran 7 tests in 1.2s\n\nFAILED (failures=2, errors=1, skipped=3)\n"),
                         {"tests": 7, "ok": False, "failures": 2, "errors": 1, "skipped": 3})
        self.assertTrue(run_suite.parse("Ran 1 test in 0.0s\n\nOK (skipped=1)\n")["ok"])


if __name__ == "__main__":
    unittest.main()
