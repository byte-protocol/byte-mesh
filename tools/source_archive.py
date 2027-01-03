"""The source archive of a version: what everybody rebuilds from (docs/UPDATE-OPEN.md section 3, owner 15.12.2026 18:23).

One tar with the committed files of byte-app (prefix byte-app/) and byte-mesh (prefix byte-mesh/) at the given commits.
Same commits = same bytes on every machine: names sorted, the time of every entry = commit time of its repository,
owner 0, mode 644/755, no local file is read (only git objects). Its SHA-256 goes into the version (release_manifest.py
--source), and a rebuilder compares its own archive with it (rebuild_note.py).

python -I -X utf8 tools/source_archive.py --app ..\\byte-app --app-commit 2364c7f --mesh . --mesh-commit HEAD --out src.tar
"""
import argparse
import hashlib
import io
import subprocess
import tarfile


def _git(repo, *args) -> bytes:
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True).stdout


def entries(repo, commit, prefix):
    commit = _git(repo, "rev-parse", commit).decode().strip()
    t = int(_git(repo, "show", "-s", "--format=%ct", commit).decode().strip())
    out = []
    for line in _git(repo, "ls-tree", "-r", "-z", commit).split(b"\0"):
        if not line:
            continue
        meta, path = line.split(b"\t", 1)
        mode, kind, obj = meta.split()
        if kind != b"blob":   # submodules are not part of the source
            continue
        out.append((prefix + path.decode("utf-8"), mode.decode(), obj.decode(), t))
    return commit, out


def build(parts, out):
    """parts = [(repo, commit, prefix)]; writes the tar, returns (sha256, size, {prefix: full commit})."""
    files, commits = [], {}
    for repo, commit, prefix in parts:
        c, e = entries(repo, commit, prefix)
        commits[prefix] = c
        files += [(n, m, o, t, repo) for n, m, o, t in e]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, mode, obj, t, repo in sorted(files):
            data = _git(repo, "cat-file", "blob", obj)
            if mode == "120000":   # a link: stored as a link, never followed
                ti = tarfile.TarInfo(name)
                ti.type, ti.linkname = tarfile.SYMTYPE, data.decode("utf-8")
            else:
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                ti.mode = 0o755 if mode == "100755" else 0o644
            ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = t, 0, 0, "", ""
            tar.addfile(ti, io.BytesIO(data) if ti.type != tarfile.SYMTYPE else None)
    raw = buf.getvalue()
    with open(out, "wb") as f:
        f.write(raw)
    return hashlib.sha256(raw).hexdigest(), len(raw), commits


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--app", required=True)
    a.add_argument("--app-commit", default="HEAD")
    a.add_argument("--mesh", required=True)
    a.add_argument("--mesh-commit", default="HEAD")
    a.add_argument("--out", default="byte-source.tar")
    r = a.parse_args()
    sha, size, commits = build([(r.app, r.app_commit, "byte-app/"), (r.mesh, r.mesh_commit, "byte-mesh/")], r.out)
    print(r.out, size, "bytes", "sha256", sha, "commits", commits)


if __name__ == "__main__":
    main()
