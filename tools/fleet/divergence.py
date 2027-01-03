"""Divergence and stall alarm over the round certificates of several nodes (release checklist R12 and R32).

Every node certifies the rounds of the network and keeps the certificates (`rounds.json`, archive `rounds_certs.jsonl`,
`mesh/rounds.py`). Two nodes on the same chain hold the SAME body for every certified round: the digest of the body
(`notary.round_commitment`) is what the confirmers voted on. This tool collects, round by round, what every named node
holds, compares, prints a table and ends with an exit code a long run can act on:

    0  every compared round agrees (and nobody stalls)
    1  a node was unreachable (the others were still compared; see the table)
    2  DIVERGENCE: two nodes hold different digests for one round, or one node certified a round that another one
       settled as dead/empty, or the total supply differs between nodes on the same settled round
    3  STALL: a node's settled round lags more than --lag rounds behind the best node (or behind its own clock)

Sources (one `--node NAME=SPEC` per node; the spec says how to reach it):

    dir:PATH              a data dir on this machine (rounds.json, rounds_certs.jsonl, events.jsonl)
    ssh:TARGET:PATH       the same dir on another machine over ssh; TARGET may carry ssh options
                          («ssh:-J root@hub user@10.0.0.2:~/.local/share/byte/*/data»), PATH may be a glob
    adb:SERIAL            an Android phone over adb: the app's diagnostic file
                          /sdcard/Android/data/org.bytenet.app/files/diag/node.json (its node log: round, how, relays;
                          the digest too from 0.140 on). No root, no token needed.
    http:URL:TOKEN        a node's API (X-Byte-Token): /api/status (settled, round, supply) and /api/explorer (round
                          events with how, relays, issuance; digest from 0.140 on)

What a node without a digest for a round (an older version, a text log) still contributes: its class of the round
(settled or dead/empty) and the size of the closing list; both are compared too. Rounds a node holds no information
about are «gaps», listed per node, never counted as divergence (a node that was away minted them from a checkpoint).

    python -I -X utf8 tools/fleet/divergence.py --node pc=dir:%APPDATA%/BYTE/node/data \
        --node server=ssh:root@server:/var/lib/byte-einwahl/data --node phoneB=adb:SERIAL --log divergence.jsonl

`--log FILE` appends one JSON line per run (time, per node settled/last digest/reachable, compared, divergent, exit) for
the 7-day long run of R12: a cron or task runs this every hour, the exit code is the alarm, the log is the evidence.
Written in release watch run 5 (task 0251, 29.12.2026); the first real run of it over the PC, the laptop, the entry-point
server and phone B is in docs/RELEASE-0.x.md (R12, R32).
"""
import argparse
import base64
import glob
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from mesh import notary  # noqa: E402

DIAG = "/sdcard/Android/data/org.bytenet.app/files/diag/node.json"
FILES = ("rounds.json", "rounds_certs.jsonl", "events.jsonl")
SETTLED = re.compile(r"Round (\d+) settled \((\w+)\): (\d+) relay")
DEAD = re.compile(r"Rounds? (\d+)(?:-(\d+))?(?: \(\d+\))?: never certified")
EMPTY = re.compile(r"Rounds? (\d+)(?:-(\d+))?(?: \(\d+\))?: no chip place and no stake took part")
DIGEST = re.compile(r"[·,] digest ([0-9a-f]{12,64})\s*$")
SHORT = 12   # hex digits of a digest shown and compared when one side holds only the short form (event text)


class Unreachable(Exception):
    pass


# ---------- what a node reports ----------

def empty_view(name):
    return {"name": name, "settled": None, "round": None, "supply": None, "rounds": {}, "reachable": True, "error": ""}


def _entry(view, r, how=None, digest=None, relays=None, issuance=None):
    e = view["rounds"].setdefault(int(r), {"how": None, "digest": None, "relays": None, "issuance": None})
    if how and e["how"] in (None, "none"):
        e["how"] = how
    elif how and how != e["how"] and how in ("certified", "settled"):
        e["how"] = how   # a certificate wins over an older «dead» line of the same round (the fork choice healed it)
    if digest:
        e["digest"] = digest
    if relays is not None:
        e["relays"] = int(relays)
    if issuance is not None:
        e["issuance"] = str(issuance)
    return e


def take_cert(view, cert):
    body = cert.get("round") if isinstance(cert, dict) else None
    if not isinstance(body, dict) or type(body.get("round")) is not int:
        return
    _entry(view, body["round"], how="certified", digest=notary.round_commitment(body), relays=len(body.get("relays") or []))


def take_event(view, ev):
    """A round event of the node (events.jsonl, /api/explorer, the phone's diag log parsed into dicts)."""
    if not isinstance(ev, dict) or ev.get("type") != "round":
        return
    how, text = ev.get("how"), str(ev.get("text") or "")
    r = ev.get("round")
    if how == "dead" or DEAD.search(text):
        first = ev.get("first", r)
        m = DEAD.search(text)
        if m:
            first, r = int(m.group(1)), int(m.group(2) or m.group(1))
        for s in range(int(first), int(r) + 1):
            _entry(view, s, how="dead")
        return
    if how == "empty" or EMPTY.search(text):
        m = EMPTY.search(text)
        if m:
            first, r = int(m.group(1)), int(m.group(2) or m.group(1))
        else:
            first = ev.get("first", r)
        for s in range(int(first), int(r) + 1):
            _entry(view, s, how="empty")
        return
    m = SETTLED.search(text)
    if m:
        d = ev.get("digest") or (DIGEST.search(text).group(1) if DIGEST.search(text) else None)
        _entry(view, int(m.group(1)), how="certified", digest=d, relays=int(m.group(3)), issuance=ev.get("issuance"))


def parse_diag_log(view, text):
    """The phone's node log: «[name HH:MM:SS] round: Round 12 settled (certified): 1 relay(s) …»."""
    for line in text.splitlines():
        if "] round: " not in line:
            continue
        msg = line.split("] round: ", 1)[1]
        take_event(view, {"type": "round", "text": msg})
    settled = [r for r, e in view["rounds"].items() if e["how"]]
    if settled and view["settled"] is None:
        view["settled"] = max(settled)


def from_files(view, files: dict):
    """files: name -> bytes of rounds.json / rounds_certs.jsonl / events.jsonl (whatever exists)."""
    if files.get("rounds_certs.jsonl"):
        for line in files["rounds_certs.jsonl"].decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            take_cert(view, d.get("cert") if isinstance(d, dict) else None)   # the last line of a round wins
    if files.get("rounds.json"):
        try:
            d = json.loads(files["rounds.json"].decode("utf-8", errors="replace"))
        except ValueError:
            d = {}
        for c in (d.get("certs") or {}).values():
            take_cert(view, c)
        if type(d.get("settled")) is int:
            view["settled"] = d["settled"]
    if files.get("events.jsonl"):
        for line in files["events.jsonl"].decode("utf-8", errors="replace").splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if isinstance(ev, dict) and ev.get("how") in ("dead", "empty"):
                take_event(view, ev)
    return view


# ---------- the sources ----------

def read_dir(name, path):
    path = os.path.expandvars(os.path.expanduser(path))
    hits = sorted(glob.glob(path)) or [path]
    path = hits[0]
    if not os.path.isdir(path):
        raise Unreachable(f"no such dir: {path}")
    files = {}
    for f in FILES:
        p = os.path.join(path, f)
        if os.path.exists(p):
            with open(p, "rb") as fh:
                files[f] = fh.read()
    if not files:
        raise Unreachable(f"no rounds files in {path}")
    return from_files(empty_view(name), files)


def read_ssh(name, target, path, timeout=90):
    cmd = (f"d=$(ls -d {path} 2>/dev/null | head -1); [ -n \"$d\" ] || exit 44; cd \"$d\" && "
           f"tar czf - --ignore-failed-read {' '.join(FILES)} 2>/dev/null | base64 -w0")
    try:
        r = subprocess.run(["ssh", "-o", "ConnectTimeout=15", "-o", "BatchMode=yes", *shlex.split(target), cmd],
                           capture_output=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as e:
        raise Unreachable(f"ssh: {e}") from None
    if r.returncode == 44:
        raise Unreachable(f"ssh: no dir {path}")
    if r.returncode or not r.stdout.strip():
        raise Unreachable(f"ssh exit {r.returncode}: {r.stderr.decode(errors='replace')[-200:]}")
    try:
        blob = base64.b64decode(r.stdout.strip())
        files = {}
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
            for m in t.getmembers():
                if m.isfile() and os.path.basename(m.name) in FILES:
                    files[os.path.basename(m.name)] = t.extractfile(m).read()
    except (ValueError, tarfile.TarError) as e:
        raise Unreachable(f"ssh: bad archive: {e}") from None
    if not files:
        raise Unreachable("ssh: archive empty")
    return from_files(empty_view(name), files)


def read_adb(name, serial, timeout=60, adb="adb"):
    try:
        r = subprocess.run([adb, "-s", serial, "shell", f"cat {DIAG}"], capture_output=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as e:
        raise Unreachable(f"adb: {e}") from None
    out = r.stdout.decode("utf-8", errors="replace")
    if r.returncode or not out.strip().startswith("{"):
        raise Unreachable(f"adb exit {r.returncode}: {(out or r.stderr.decode(errors='replace'))[:200].strip()}")
    try:
        d = json.loads(out)
    except ValueError as e:
        raise Unreachable(f"adb: diag not JSON: {e}") from None
    v = empty_view(name)
    v["version"] = d.get("version")
    parse_diag_log(v, str(d.get("log") or ""))
    return v


def read_http(name, url, token, timeout=30):
    def get(path):
        req = urllib.request.Request(url.rstrip("/") + path, headers={"X-Byte-Token": token})
        with urllib.request.urlopen(req, timeout=timeout) as f:
            return json.loads(f.read().decode("utf-8", errors="replace"))
    try:
        st = get("/api/status")
        ex = get("/api/explorer")
    except (OSError, ValueError) as e:
        raise Unreachable(f"http: {e}") from None
    v = empty_view(name)
    rounds = st.get("rounds") or {}
    v["settled"], v["round"] = rounds.get("settled"), rounds.get("round")
    v["supply"] = str(st.get("total_supply")) if st.get("total_supply") is not None else None
    v["version"] = (st.get("build") or {}).get("version")
    for ev in ex.get("events") or []:
        take_event(v, ev)
    return v


def read_spec(name, spec, adb="adb"):
    kind, _, rest = spec.partition(":")
    if kind == "dir":
        return read_dir(name, rest)
    if kind == "ssh":
        target, _, path = rest.rpartition(":")
        if not target:
            raise Unreachable("ssh spec needs TARGET:PATH")
        return read_ssh(name, target, path)
    if kind == "adb":
        return read_adb(name, rest, adb=adb)
    if kind == "http":
        url, _, token = rest.rpartition(":")
        return read_http(name, url, token)
    raise Unreachable(f"unknown source kind {kind!r}")


# ---------- the comparison ----------

def _same_digest(a, b):
    n = min(len(a), len(b))
    return a[:n] == b[:n]


def compare(views: list, lag: int = 3) -> dict:
    """views: what every reachable node reports. Returns the verdict with every divergent round."""
    names = [v["name"] for v in views]
    all_rounds = sorted(set().union(*[set(v["rounds"]) for v in views])) if views else []
    divergent, compared = [], 0
    for r in all_rounds:
        have = {v["name"]: v["rounds"][r] for v in views if r in v["rounds"] and v["rounds"][r]["how"]}
        if len(have) < 2:
            continue
        compared += 1
        reasons = []
        digests = {n: e["digest"] for n, e in have.items() if e["digest"]}
        ds = list(digests.items())
        for i in range(len(ds)):
            for j in range(i + 1, len(ds)):
                if not _same_digest(ds[i][1], ds[j][1]):
                    reasons.append(f"digest {ds[i][0]} {ds[i][1][:SHORT]} != {ds[j][0]} {ds[j][1][:SHORT]}")
        classes = {n: ("settled" if e["how"] not in ("dead", "empty") else "none") for n, e in have.items()}
        if len(set(classes.values())) > 1:
            reasons.append("class " + ", ".join(f"{n}:{have[n]['how']}" for n in have))
        relays = {n: e["relays"] for n, e in have.items() if e["relays"] is not None and classes[n] == "settled"}
        if len(set(relays.values())) > 1:
            reasons.append("relays " + ", ".join(f"{n}:{k}" for n, k in relays.items()))
        if reasons:
            divergent.append({"round": r, "why": reasons})
    settled = {v["name"]: v["settled"] for v in views if type(v["settled"]) is int}
    best = max(settled.values()) if settled else None
    stalled = [n for n, s in settled.items() if best is not None and best - s > lag]
    for v in views:   # a node whose own clock says the round is far ahead of what it settled
        if type(v.get("round")) is int and type(v["settled"]) is int and v["round"] - v["settled"] > lag + 1:
            stalled.append(v["name"])
    supplies = {}
    for v in views:
        if v.get("supply") is not None and type(v["settled"]) is int:
            supplies.setdefault(v["settled"], {})[v["name"]] = v["supply"]
    for s, by in supplies.items():
        if len(set(by.values())) > 1:
            divergent.append({"round": s, "why": ["supply " + ", ".join(f"{n}:{x}" for n, x in by.items())]})
    gaps = {}
    for v in views:
        if type(v["settled"]) is int:
            g = [r for r in range(0, v["settled"] + 1) if not (v["rounds"].get(r) or {}).get("how")]
            if g:
                gaps[v["name"]] = g
    return {"names": names, "compared": compared, "divergent": divergent, "stalled": sorted(set(stalled)),
            "settled": settled, "gaps": gaps}


def verdict_exit(result: dict, unreachable: list) -> int:
    if result["divergent"]:
        return 2
    if result["stalled"]:
        return 3
    if unreachable:
        return 1
    return 0


def table(views, result, unreachable) -> str:
    out = []
    for v in views:
        certified = sum(1 for e in v["rounds"].values() if e["how"] not in (None, "dead", "empty"))
        with_digest = sum(1 for e in v["rounds"].values() if e["digest"])
        last = max((r for r, e in v["rounds"].items() if e["digest"]), default=None)
        out.append(f"{v['name']:<10} settled {str(v['settled']):>5}  certified {certified:>4}  digests {with_digest:>4}"
                   f"  last digest {(v['rounds'][last]['digest'][:SHORT] + ' @' + str(last)) if last is not None else '-':<20}"
                   f"  version {v.get('version') or '?'}  gaps {len(result['gaps'].get(v['name'], []))}")
    for n, why in unreachable:
        out.append(f"{n:<10} UNREACHABLE: {why}")
    out.append(f"rounds compared {result['compared']}, divergent {len(result['divergent'])}, stalled {result['stalled'] or 'none'}")
    for d in result["divergent"][:40]:
        out.append(f"  DIVERGENCE round {d['round']}: " + "; ".join(d["why"]))
    if len(result["divergent"]) > 40:
        out.append(f"  … {len(result['divergent']) - 40} more")
    for n, g in result["gaps"].items():
        out.append(f"  gaps {n}: {len(g)} rounds without a certificate here: {g[:12]}{' …' if len(g) > 12 else ''}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--node", action="append", default=[], help="NAME=SPEC, see the module doc")
    ap.add_argument("--lag", type=int, default=3, help="rounds a node may lag behind the best one before it counts as stalled")
    ap.add_argument("--log", default="", help="append one JSON line per run")
    ap.add_argument("--adb", default=os.environ.get("ADB", "adb"))
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    a = ap.parse_args(argv)
    if len(a.node) < 2:
        ap.error("at least two --node NAME=SPEC")
    views, unreachable = [], []
    for item in a.node:
        name, _, spec = item.partition("=")
        if not spec:
            ap.error(f"--node needs NAME=SPEC, got {item!r}")
        try:
            views.append(read_spec(name, spec, adb=a.adb))
        except Unreachable as e:
            unreachable.append((name, str(e)))
    result = compare(views, lag=a.lag)
    code = verdict_exit(result, unreachable)
    print(table(views, result, unreachable))
    print("exit", code, {0: "agree", 1: "unreachable", 2: "DIVERGENCE", 3: "STALL"}[code])
    if a.json:
        print(json.dumps({"result": result, "unreachable": unreachable}, indent=1))
    if a.log:
        line = {"t": int(time.time()), "time": time.strftime("%Y-%m-%dT%H:%M:%S"), "exit": code,
                "compared": result["compared"], "divergent": [d["round"] for d in result["divergent"]][:50],
                "stalled": result["stalled"], "unreachable": [n for n, _ in unreachable],
                "nodes": {v["name"]: {"settled": v["settled"], "version": v.get("version"),
                                      "certified": sum(1 for e in v["rounds"].values() if e["how"] not in (None, "dead", "empty")),
                                      "last_digest": next((v["rounds"][r]["digest"][:SHORT] + "@" + str(r)
                                                           for r in sorted(v["rounds"], reverse=True) if v["rounds"][r]["digest"]), None)}
                          for v in views}}
        with open(a.log, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
