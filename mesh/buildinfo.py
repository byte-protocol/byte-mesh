"""Build id of a BYTE build: "Version 0.6 · build <byte-app commit>/<byte-mesh commit> · <date>".

Made at build time (byte-app tools/build_id.py, Android build.sh, desktop build.rs, install_desktop/release_desktop) and
written next to the node code as mesh/build.json (not in git). A node without that file (run from a checkout) asks git for
its own commit and shows "dev" for the app part. The node shows it in /api/status and /api/update ("build").
"""
import json
import os
import subprocess
import time

from .update import APP_VERSION_NAME

HERE = os.path.dirname(os.path.abspath(__file__))
FILE = os.path.join(HERE, "build.json")


def git_short(repo):
    """Short commit of a checkout, "+" appended when the working tree has changes; "" without git."""
    try:
        c = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short=7", "HEAD"], capture_output=True, text=True,
                           timeout=10).stdout.strip()
        if not c:
            return ""
        dirty = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True, timeout=10).stdout.strip()
        return c + ("+" if dirty else "")
    except (OSError, subprocess.SubprocessError):
        return ""


def make(app_commit, mesh_commit, date=None, version=APP_VERSION_NAME):
    d = date or time.strftime("%Y-%m-%d", time.gmtime())
    a, m = app_commit or "dev", mesh_commit or "dev"
    return {"version": version, "app": a, "mesh": m, "date": d, "text": f"Version {version} · build {a}/{m} · {d}"}


def write(path, info):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(info, f, ensure_ascii=False)


_cache = None


def current():
    """The build id of this node code: mesh/build.json, else git of the checkout (app part "dev")."""
    global _cache
    if _cache is None:
        try:
            with open(FILE, encoding="utf-8") as f:
                b = json.load(f)
            _cache = make(str(b.get("app", "")), str(b.get("mesh", "")), str(b.get("date", "")) or None, str(b.get("version") or APP_VERSION_NAME))
        except (OSError, ValueError, AttributeError):
            _cache = make("", git_short(os.path.dirname(HERE)))
    return _cache
