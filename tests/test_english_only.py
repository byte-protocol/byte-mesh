"""One language in the repository (release checklist R37): comments, docstrings, log lines and documentation are English.

Scans every tracked text file for German words and umlauts (the same pattern as the export scan's category `deutsch`) and
fails on the first new one. German is allowed only where the MEANING must be German: search stop words, locale words of the
hotspot page, the codebook phrases, fuzz alphabets, captured sample pages of search engines and quoted outputs of the fleet
tools. Every exception below names its file and reason; an exception whose file no longer exists fails the test too.
"""
import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
GERMAN = re.compile(r"[äöüÄÖÜß]|\b(und|nicht|wird|keine|oder|für|Runde|Geraet)\b")
BINARY = re.compile(r"\.(apk|zip|jar|so|dll|exe|png|jpe?g|gif|webp|ico|icns|ttf|otf|woff2?|tar|gz|pdf|bin|onnx|der|pem)$", re.I)
# (path pattern, line pattern or None for the whole file, reason)
ALLOWED = [
    (r"^tests/test_english_only\.py$", None, "this guard carries the pattern and the German examples"),
    (r"^mesh/search\.py$", None, "German stop words of the search index"),
    (r"^mesh/hotspot\.py$", None, "locale words («none» in several languages) of the hotspot page"),
    (r"^mesh/codebook_data\.py$", None, "the codebook carries phrases in several languages"),
    (r"^tests/fuzz/gen\.py$", None, "fuzz alphabet with umlauts"),
    (r"^tests/samples/web_search/", None, "captured result pages of real search engines"),
    (r"^tests/test_shares\.py$", None, "a German text sample for the share search"),
    (r"^tests/test_welcome\.py$", None, "captured German output of netsh"),
    (r"^docs/STATUS\.md$", r"· Runde \d+ settled", "quoted status line of the fleet tool"),
    (r"^(docs/HOTSPOT\.md|docs/STATUS\.md|tests/test_hotspot\.py)$", r"«PW oder Passwort, Doppelpunkt",
     "the owner's quoted words naming the two hotspot name forms (task 6c29)"),
]


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def german_lines(path: str) -> list[tuple[int, str]]:
    if BINARY.search(path):
        return []
    try:
        text = (ROOT / path).read_text(encoding="utf-8")
    except (UnicodeDecodeError, FileNotFoundError, OSError):
        return []
    hits = []
    for n, line in enumerate(text.split("\n"), 1):
        if not GERMAN.search(line):
            continue
        if any(re.search(pp, path) and (lp is None or re.search(lp, line)) for pp, lp, _ in ALLOWED):
            continue
        hits.append((n, line.strip()[:120]))
    return hits


class EnglishOnly(unittest.TestCase):
    def setUp(self):
        try:
            self.files = tracked_files()
        except (OSError, subprocess.CalledProcessError) as e:   # no git: nothing to scan
            self.skipTest(f"git ls-files failed: {e}")

    def test_no_german_outside_the_allowed_places(self):
        found = []
        for p in self.files:
            found += [f"{p}:{n}: {line}" for n, line in german_lines(p)]
        self.assertEqual(found, [], "German text outside the allowed places (translate it or add a named exception):\n"
                         + "\n".join(found[:40]))

    def test_every_exception_still_names_a_file(self):
        for pp, _lp, reason in ALLOWED:
            self.assertTrue(any(re.search(pp, p) for p in self.files), f"stale exception {pp!r} ({reason})")


if __name__ == "__main__":
    unittest.main()
