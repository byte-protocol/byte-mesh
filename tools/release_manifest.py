"""Signs a version (byte-update.json) with YOUR publisher key. Anybody may publish (owner 15.12.2026 18:23): every device
decides itself whether it follows your key; the old release key is one publisher among many (docs/UPDATE-OPEN.md).

python -I -X utf8 tools/release_manifest.py --key KEYFILE --serial 2 --min-app 2 --latest-app 2 --apk byte-mesh.apk
        --apk-url byte-mesh-2.apk --out byte-update.json

Key file = JSON {"raw": <hex>}, kept outside every program folder. Upload byte-update.json and the APK to the update server
(its address is "update_url" in the node config). Serial must be higher than the last release.
Desktop bundles: --file windows=PATH.zip=URL --file linux=PATH.zip=URL (repeatable; the SHA-256 and size are signed in).
Since 0.59: --source ARCHIVE=URL (tools/source_archive.py: what everybody rebuilds from), --commit, --parent (id of the
version this builds on), --name (shown label), --rule NAME (a ledger rule this version can switch on, repeatable).
--apk-unsigned APK (the aligned APK before apksigner, build.sh writes build/byte-app-unsigned.apk): its hash is what a
rebuilder with ANOTHER app signing key gets too (Android forces one key per app id; task b278). --commit should be the
build id label «<byte-app commit>/<byte-mesh commit>» of mesh/build.json, so a device can see who rebuilt the very
version it runs (update.UpdateState.suggested).
--min-app is still written for nodes up to 0.58 (keep it low: they would refuse neighbours below it); 0.59 ignores it.
"""
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import update  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--key", required=True)
    a.add_argument("--serial", type=int, required=True)
    a.add_argument("--min-app", type=int, required=True)
    a.add_argument("--min-proto", type=int, default=update.PROTOCOL)
    a.add_argument("--latest-app", type=int, required=True)
    a.add_argument("--apk")
    a.add_argument("--apk-url", default="")
    a.add_argument("--apk-unsigned", help="the APK before signing (build/byte-app-unsigned.apk): what rebuilders with their own app key compare")
    a.add_argument("--file", action="append", default=[], metavar="PLATFORM=PATH=URL")
    a.add_argument("--source", metavar="PATH=URL")
    a.add_argument("--commit", default="")
    a.add_argument("--parent", default="")
    a.add_argument("--name", default="")
    a.add_argument("--rule", action="append", default=[])
    a.add_argument("--channel", default="", choices=["", "stable", "beta"],
                   help="beta = a beta version (GitHub pre-release; only devices with «Receive beta versions» on take it), default stable")
    a.add_argument("--out", default="byte-update.json")
    r = a.parse_args()
    with open(r.key, encoding="utf-8") as f:
        k = SigningKey(bytes.fromhex(json.load(f)["raw"]))
    sha, size = "", 0
    if r.apk:
        with open(r.apk, "rb") as f:
            data = f.read()
        sha, size = hashlib.sha256(data).hexdigest(), len(data)
    files = {}
    for spec in r.file:
        plat, path, url = spec.split("=", 2)
        with open(path, "rb") as f:
            data = f.read()
        files[plat] = {"url": url, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    unsigned = None
    if r.apk_unsigned:
        with open(r.apk_unsigned, "rb") as f:
            unsigned = {"android": hashlib.sha256(f.read()).hexdigest()}
    source = None
    if r.source:
        path, url = r.source.split("=", 1)
        with open(path, "rb") as f:
            data = f.read()
        source = {"url": url, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    m = update.sign_manifest(k, r.serial, r.min_app, r.min_proto, r.latest_app, r.apk_url, sha, size, files=files,
                             source=source, commit=r.commit, parent=r.parent, rules=r.rule, name=r.name, unsigned=unsigned,
                             channel=r.channel)
    b = update.open_manifest(m)
    assert b
    print("publisher", k.id, "version id", b["id"])
    with open(r.out, "w", encoding="utf-8") as f:
        json.dump(m, f)
    print("written:", r.out, "serial", r.serial, "min app", r.min_app, "latest", r.latest_app, "channel", b["channel"])


if __name__ == "__main__":
    main()
