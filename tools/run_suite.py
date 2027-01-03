"""Run the whole test suite with one command and a time limit (release checklist R07).

    python -I -X utf8 tools/run_suite.py                 # every tests/test_*.py
    python -I -X utf8 tools/run_suite.py -k round        # modules whose name holds "round"
    python -I -X utf8 tools/run_suite.py --json out.json # summary as JSON as well
    python -I -X utf8 tools/run_suite.py --log-dir logs  # full output of every red or flaky run, one file each

Each test module runs in its own Python process (``unittest discover -s tests -t . -p
<module>``), one after the other, so a module that leaks threads, sockets or global state
cannot turn a later module red, and a module that hangs is stopped at its own time limit
instead of stalling the whole run. A few modules use fixed ports 1847x: never run two
suites on one machine at once.

A module that is red is run once more alone. Red again: it is red. Green on the repeat:
it is listed as «flaky» (timing or load), with the output of the red run kept, and does
not fail the run unless ``--strict`` is given.

Exit codes: 0 every module green (flaky ones listed), 1 a module red (or flaky under
``--strict``), 2 the total time limit was reached before every module ran, 3 no module found.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MODULE_LIMIT_S = 600      # one module; the slowest green module took about 100 s on the PC
TOTAL_LIMIT_S = 3600      # the whole run; about 15 minutes on the PC (31.12.2026)

_RAN = re.compile(r"^Ran (\d+) tests? in ([\d.]+)s", re.M)
_TAIL = re.compile(r"^(OK|FAILED)\b(?: \((.*)\))?", re.M)
_COUNT = re.compile(r"(failures|errors|skipped|expected failures|unexpected successes)=(\d+)")


def parse(output: str) -> dict:
    """Read the summary unittest prints at the end of a module's run."""
    out = {"tests": 0, "ok": False, "failures": 0, "errors": 0, "skipped": 0}
    ran = _RAN.findall(output)
    if ran:
        out["tests"] = int(ran[-1][0])
    tails = _TAIL.findall(output)
    if tails:
        word, detail = tails[-1]
        out["ok"] = word == "OK"
        for key, n in _COUNT.findall(detail or ""):
            if key in ("failures", "errors", "skipped"):
                out[key] = int(n)
    return out


def modules(tests_dir: Path, pattern: str = "") -> list[str]:
    names = sorted(p.name for p in tests_dir.glob("test_*.py"))
    return [n for n in names if pattern in n]


def run_module(name: str, top: Path, tests_dir: Path, limit_s: float) -> dict:
    """Run one module in a fresh process; never raises."""
    cmd = [sys.executable, "-I", "-X", "utf8", "-m", "unittest", "discover",
           "-s", str(tests_dir.relative_to(top)), "-t", ".", "-p", name]
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, cwd=top, env=env, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=limit_s)
        output = (p.stdout or "") + (p.stderr or "")
        res = parse(output)
        res["code"] = p.returncode
        res["timeout"] = False
        # a module that ends with exit 0 and no summary (import error caught somewhere) is red
        res["ok"] = res["ok"] and p.returncode == 0
    except subprocess.TimeoutExpired as e:
        raw = (e.stdout or b"") + (e.stderr or b"")
        output = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
        res = parse(output)
        res.update(ok=False, code=None, timeout=True)
    res["module"] = name
    res["seconds"] = round(time.monotonic() - t0, 1)
    res["output"] = output
    return res


def red_lines(output: str, n: int = 12) -> list[str]:
    """The FAIL/ERROR headers and the last lines of a red module, for the summary."""
    heads = [ln for ln in output.splitlines() if ln.startswith(("FAIL:", "ERROR:"))]
    return heads[:n] or output.splitlines()[-n:]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("-k", default="", help="only modules whose file name holds this text")
    ap.add_argument("--module-limit", type=float, default=MODULE_LIMIT_S)
    ap.add_argument("--total-limit", type=float, default=TOTAL_LIMIT_S)
    ap.add_argument("--strict", action="store_true", help="a flaky module fails the run")
    ap.add_argument("--no-repeat", action="store_true", help="do not run a red module again")
    ap.add_argument("--json", help="write the summary (without outputs) to this file")
    ap.add_argument("--log-dir", help="write the full output of every red run (also the red first run of a flaky "
                                      "module) to <dir>/<module>.<n>.log")
    ap.add_argument("--top", default=str(ROOT), help=argparse.SUPPRESS)
    ap.add_argument("--tests", default="tests", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    top = Path(a.top).resolve()
    tests_dir = (top / a.tests).resolve()
    names = modules(tests_dir, a.k)
    if not names:
        print("no test module found", file=sys.stderr)
        return 3

    start = time.monotonic()
    results, red, flaky, not_run = [], [], [], []
    for i, name in enumerate(names, 1):
        left = a.total_limit - (time.monotonic() - start)
        if left <= 0:
            not_run = names[i - 1:]
            break
        r = run_module(name, top, tests_dir, min(a.module_limit, left))
        state = "ok" if r["ok"] else ("TIMEOUT" if r["timeout"] else "RED")
        if not r["ok"] and not a.no_repeat and a.total_limit - (time.monotonic() - start) > 0:
            again = run_module(name, top, tests_dir,
                               min(a.module_limit, a.total_limit - (time.monotonic() - start)))
            if again["ok"]:
                state = "flaky"
                again["first_run"] = {k: r[k] for k in ("failures", "errors", "timeout", "seconds")}
                again["first_output"] = r["output"]
                r = again
        r["state"] = state
        if a.log_dir and state != "ok":
            d = Path(a.log_dir)
            d.mkdir(parents=True, exist_ok=True)
            runs = [r.get("first_output")] if state == "flaky" else [r["output"]]
            for n, text in enumerate(runs, 1):
                (d / f"{name}.{n}.log").write_text(text or "", encoding="utf-8")
        results.append(r)
        (flaky if state == "flaky" else red if state in ("RED", "TIMEOUT") else []).append(r)
        print(f"[{i:3}/{len(names)}] {state:7} {r['seconds']:7.1f}s {r['tests']:4} tests  {name}",
              flush=True)

    total_s = round(time.monotonic() - start, 1)
    tests = sum(r["tests"] for r in results)
    print()
    print(f"modules {len(results)} of {len(names)}, tests {tests}, red {len(red)}, "
          f"flaky {len(flaky)}, not run {len(not_run)}, {total_s} s")
    for r in red:
        print(f"\nRED {r['module']}" + (" (time limit)" if r["timeout"] else ""))
        for ln in red_lines(r["output"]):
            print("   ", ln)
    for r in flaky:
        print(f"\nflaky {r['module']}: red on the first run, green alone")
        for ln in red_lines(r["first_output"], 6):
            print("   ", ln)
    if not_run:
        print(f"\ntotal time limit {a.total_limit:.0f} s reached, not run: {', '.join(not_run)}")

    if a.json:
        keep = ("module", "state", "tests", "failures", "errors", "skipped", "seconds",
                "timeout", "first_run")
        summary = {"total_seconds": total_s, "tests": tests, "not_run": not_run,
                   "modules": [{k: r[k] for k in keep if k in r} for r in results]}
        Path(a.json).write_text(json.dumps(summary, indent=1), encoding="utf-8")

    if not_run:
        return 2
    if red or (a.strict and flaky):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
