"""«I built this version myself and got these files»: hashes what YOU built and lets your own node sign the rebuild note
(POST /api/update/rebuild, signed with the node's key, spread to the neighbours). Anybody may do this, no admission
(owner 15.12.2026 18:23). Every device that follows you then sees «rebuilt by …»; a different file shows red there.

python -I -X utf8 tools/rebuild_note.py --version <id> --source byte-source.tar --file android=byte-app.apk
        [--file windows=byte-windows-59.zip] [--reviewed] [--node http://127.0.0.1:8480 --token TOKEN]

The version id is in Settings > Updates (or GET /api/update "versions"). The source archive comes from
tools/source_archive.py at the commits the version names; your own build of it gives the platform files.
Android: name the APK BEFORE signing as android-unsigned=build/byte-app-unsigned.apk (your app key differs from the
publisher's, Android forces one key per app id; the unsigned file is the same for everybody: byte-app tools/repro_build.py).
"""
import argparse
import hashlib
import json
import urllib.request


def sha_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(65536), b""):
            h.update(c)
    return h.hexdigest()


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--version", required=True)
    a.add_argument("--source", required=True)
    a.add_argument("--file", action="append", default=[], metavar="PLATFORM=PATH")
    a.add_argument("--reviewed", action="store_true", help="you also read the changes")
    a.add_argument("--node", default="http://127.0.0.1:8480")
    a.add_argument("--token", default="")
    r = a.parse_args()
    files = {"source": sha_of(r.source)}
    for spec in r.file:
        plat, path = spec.split("=", 1)
        files[plat] = sha_of(path)
    body = json.dumps({"version": r.version, "files": files, "reviewed": r.reviewed}).encode()
    req = urllib.request.Request(r.node.rstrip("/") + "/api/update/rebuild", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-Byte-Token": r.token})
    with urllib.request.urlopen(req, timeout=30) as resp:
        st = json.loads(resp.read())
    v = [x for x in st.get("versions", []) if x.get("id") == r.version]
    print("rebuild note signed:", files, "| state here:", v[0].get("state") if v else "version not newer than this app")


if __name__ == "__main__":
    main()
