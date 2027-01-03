"""«This key signs no more versions»: a publisher's key retires itself and may name a successor (variant B of the update
review, docs/UPDATE-OPEN.md §13, task 5194). Signed with the publisher's key file (the same file release_manifest.py uses),
then handed to a running node (POST /api/update {"what": "retire", "r": …}) which passes it on to the network; every device
that followed the key stops following and sees the successor as a suggestion (a tap, never by itself).

python -I -X utf8 tools/retire_key.py --key KEYFILE [--successor KEYID] [--note TEXT] [--out retire.json]
        [--node http://127.0.0.1:8480 --token TOKEN]
"""
import argparse
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import update  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--key", required=True, help="the publisher's key file (json with \"raw\")")
    a.add_argument("--successor", default=None, help="key id (64 hex) the devices should be offered to follow instead")
    a.add_argument("--note", default="", help="a few words for the devices (max 160)")
    a.add_argument("--out", default=None, help="write the signed retirement here (json)")
    a.add_argument("--node", default=None, help="hand it to this node's owner API")
    a.add_argument("--token", default=None, help="the node's X-Byte-Token")
    x = a.parse_args()
    with open(x.key, encoding="utf-8") as f:
        k = SigningKey(bytes.fromhex(json.load(f)["raw"]))
    r = update.sign_retire(k, x.successor, x.note)
    assert update.check_retire(r)
    print(json.dumps(r, indent=1))
    if x.out:
        with open(x.out, "w", encoding="utf-8") as f:
            json.dump(r, f, indent=1)
    if x.node:
        req = urllib.request.Request(x.node.rstrip("/") + "/api/update", data=json.dumps({"what": "retire", "r": r}).encode(),
                                     headers={"Content-Type": "application/json", **({"X-Byte-Token": x.token} if x.token else {})})
        with urllib.request.urlopen(req, timeout=15) as resp:
            print("node:", resp.status, json.loads(resp.read().decode()).get("retired"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
