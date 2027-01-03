"""Pack a BYTE program (docs/PROGRAMS.md) into the ZIP the app installs: program.json + the wasm module + www/.

python tools/program_pack.py FOLDER [--wasm PATH] [--out ZIP]
  FOLDER  has program.json (and www/ optionally); --wasm defaults to the module named in program.json next to it, or
          the cargo output target/wasm32-unknown-unknown/release/<name with _>.wasm two folders up (the examples workspace).
Checks the package the way the node does (mesh/programs.read_manifest + sandbox.check_module) and prints the pid.
"""
import argparse
import hashlib
import io
import json
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import programs  # noqa: E402
from mesh.programs import sandbox  # noqa: E402


def pack(folder, wasm=None, out=None):
    folder = os.path.abspath(folder)
    with open(os.path.join(folder, "program.json"), encoding="utf-8") as f:
        man = json.load(f)
    wasm_name = man.get("wasm") or "main.wasm"
    if wasm is None:
        cand = [os.path.join(folder, wasm_name),
                os.path.join(os.path.dirname(folder), "target", "wasm32-unknown-unknown", "release", man["name"].replace("-", "_") + ".wasm")]
        wasm = next((c for c in cand if os.path.isfile(c)), None)
        if wasm is None:
            raise SystemExit("no wasm module found; build it (cargo build --release --target wasm32-unknown-unknown) or pass --wasm")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("program.json", json.dumps(man, ensure_ascii=False, indent=1))
        with open(wasm, "rb") as f:
            z.writestr(wasm_name, f.read())
        www = os.path.join(folder, "www")
        if os.path.isdir(www):
            for root, _, files in os.walk(www):
                for n in sorted(files):
                    p = os.path.join(root, n)
                    z.write(p, "www/" + os.path.relpath(p, www).replace(os.sep, "/"))
    data = buf.getvalue()
    m, w, static = programs.read_manifest(data)   # the node's own checks
    if sandbox.available():
        sandbox.check_module(w)
    out = out or os.path.join(os.path.dirname(folder), "dist", m["name"] + ".zip")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "wb") as f:
        f.write(data)
    pid = hashlib.sha256(data).hexdigest()
    print(f"{out}: {len(data)} bytes, wasm {len(w)} bytes, {len(static)} static files, pid {pid}")
    return out, pid


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--wasm")
    ap.add_argument("--out")
    a = ap.parse_args()
    pack(a.folder, a.wasm, a.out)
