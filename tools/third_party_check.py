"""Third-party code of BYTE against known advisories (release checklist R19).

Lists every third-party component the node, the desktop shell and the Android build ship or depend on, with its
exact version, and asks OSV (https://osv.dev, the open advisory database of the OpenSSF; it carries the PyPI
advisories, the GitHub advisories and RustSec) which known issues touch these versions.

    python -I -X utf8 tools/third_party_check.py [--app PATH] [--apk-zip PATH] [--no-installed]
                                                 [--accepted PATH] [--report PATH] [--json] [--list]

Sources (every one that exists is read, none is required):
- `requirements.txt` of this repository: the minimum versions the node asks for (ecosystem PyPI);
- the Python packages installed on THIS machine (`importlib.metadata`): the versions the running node really loads;
- the Android node runtime: the wheel names pinned in byte-app `platforms/android/node_runtime.py`, or the
  `*.dist-info` folders of a built `py-<abi>.zip` (`--apk-zip`);
- the desktop shell: byte-app `platforms/desktop/Cargo.lock` (ecosystem crates.io, vendored crates included).

An advisory that was read, judged and found harmless for BYTE is listed in `tools/third_party_accepted.json`
(advisory id or `name@version` for a version that cannot move yet, component, reason, `until` date); it no longer
fails the check, but it is still printed, and after `until` it fails again until someone re-reads it. Exit codes:
0 = no advisory or every advisory accepted, 1 = an advisory that is not accepted, 2 = OSV not reachable or a
source could not be read. `--list` prints the components without asking OSV (no network).
"""
import argparse
import datetime as _dt
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _find_app(start=HERE) -> str:
    """The byte-app checkout next to this repository (also from a worktree under _zweige/: walk up)."""
    d = start
    for _ in range(6):
        cand = os.path.join(os.path.dirname(d), "byte-app")
        if os.path.isdir(cand):
            return cand
        d = os.path.dirname(d)
    return os.path.join(os.path.dirname(start), "byte-app")


APP_DEFAULT = _find_app()
ACCEPTED_DEFAULT = os.path.join(HERE, "tools", "third_party_accepted.json")
OSV = "https://api.osv.dev/v1"
BATCH = 500           # OSV accepts up to 1,000 queries per batch call
TIMEOUT = 30

REQ_LINE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_.\-]*)\s*(?:(==|>=|~=|>)\s*([0-9][A-Za-z0-9.\-]*))?\s*(?:#.*)?$")
WHEEL = re.compile(r"([A-Za-z0-9_]+)-(\d[A-Za-z0-9.]*)-(\d+)-(?:cp\d+|py\d)-[^\"'\s]*\.whl")
CARGO_PKG = re.compile(r'^\[\[package\]\]\r?\nname = "([^"]+)"\r?\nversion = "([^"]+)"(?:\r?\nsource = "([^"]+)")?', re.M)
DIST_INFO = re.compile(r"([A-Za-z0-9_.\-]+?)-(\d[A-Za-z0-9.]*)\.dist-info$")
ID_PREFIX = ("GHSA-", "CVE-", "RUSTSEC-", "PYSEC-", "OSV-")

# PyPI name (normalised) -> import name of the packages the node may load, for the installed set
PY_IMPORTS = ["cryptography", "cffi", "pycparser", "numpy", "reedsolo", "pillow", "wasmtime"]


def norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def component(name, version, ecosystem, where):
    return {"name": name, "version": version, "ecosystem": ecosystem, "where": where}


# ---------------------------------------------------------------- sources

def parse_requirements(text: str, where="requirements.txt (minimum)") -> list:
    """Every `name>=version` / `name==version` line; a bare name has no version and is listed without a check."""
    out = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = REQ_LINE.match(line)
        if not m:
            continue
        out.append(component(norm_py(m.group(1)), m.group(3), "PyPI", where))
    return out


def parse_cargo_lock(text: str, where="platforms/desktop/Cargo.lock") -> list:
    """Every `[[package]]` with name and version; a package without a source (a vendored or path crate) is
    checked under its crates.io name as well, because a vendored copy carries the upstream version's issues."""
    out = []
    for m in CARGO_PKG.finditer(text):
        src = m.group(3) or "vendored"
        out.append(component(m.group(1), m.group(2), "crates.io", f"{where} ({'crates.io' if 'crates.io' in src else src})"))
    return out


def parse_wheel_names(text: str, where="android wheel (node_runtime.py)") -> list:
    """`name-version-build-cpXY-...whl` names as the Android build script pins them (Chaquopy wheels)."""
    seen = {}
    for m in WHEEL.finditer(text):
        name, ver = norm_py(m.group(1)), m.group(2)
        seen.setdefault((name, ver), component(name, ver, "PyPI", where))
    return list(seen.values())


def parse_dist_info(zip_path: str, where=None) -> list:
    """The `*.dist-info` folders inside a built Android site-packages zip."""
    out = {}
    with zipfile.ZipFile(zip_path) as z:
        for n in z.namelist():
            for seg in n.split("/"):
                m = DIST_INFO.match(seg)
                if m:
                    out.setdefault((norm_py(m.group(1)), m.group(2)),
                                   component(norm_py(m.group(1)), m.group(2), "PyPI", where or os.path.basename(zip_path)))
    return list(out.values())


def installed(names=PY_IMPORTS, where="installed here") -> list:
    """The versions installed in THIS interpreter (what the node on this machine loads)."""
    import importlib.metadata as md
    out = []
    for n in names:
        try:
            out.append(component(norm_py(n), md.version(n), "PyPI", where))
        except md.PackageNotFoundError:
            continue
    return out


def collect(mesh=HERE, app=APP_DEFAULT, apk_zip=None, with_installed=True) -> tuple:
    """All components from every readable source; returns (components, sources read, sources missing). Sources are
    named relative to the two repositories (the report is committed, it must not carry a machine's paths)."""
    comps, read, missing = [], [], []
    req = os.path.join(mesh, "requirements.txt")
    if os.path.exists(req):
        with open(req, encoding="utf-8") as f:
            comps += parse_requirements(f.read())
        read.append("byte-mesh/requirements.txt")
    else:
        missing.append("byte-mesh/requirements.txt")
    if with_installed:
        comps += installed()
        read.append(f"packages installed for Python {sys.version.split()[0]} on this machine")
    runtime = os.path.join(app, "platforms", "android", "node_runtime.py")
    if os.path.exists(runtime):
        with open(runtime, encoding="utf-8") as f:
            comps += parse_wheel_names(f.read())
        read.append("byte-app/platforms/android/node_runtime.py")
    else:
        missing.append("byte-app/platforms/android/node_runtime.py")
    if apk_zip:
        if os.path.exists(apk_zip):
            comps += parse_dist_info(apk_zip)
            read.append(f"a built APK runtime: {os.path.basename(apk_zip)}")
        else:
            missing.append(f"APK runtime zip {os.path.basename(apk_zip)}")
    lock = os.path.join(app, "platforms", "desktop", "Cargo.lock")
    if os.path.exists(lock):
        with open(lock, encoding="utf-8") as f:
            comps += parse_cargo_lock(f.read())
        read.append("byte-app/platforms/desktop/Cargo.lock")
    else:
        missing.append("byte-app/platforms/desktop/Cargo.lock")
    return comps, read, missing


# ---------------------------------------------------------------- OSV

def _http_json(url: str, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "byte-third-party-check"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode("utf-8"))


def osv_fetch(path: str, body=None):
    """GET/POST against OSV; replaced by a fake in the tests."""
    return _http_json(OSV + path, body)


def query_osv(components: list, fetch=osv_fetch) -> dict:
    """{(name, version, ecosystem): [vuln detail dicts]} for every component with a version. Batch query first, then
    one detail call per distinct advisory id (summary, aliases, affected ranges)."""
    keys = []
    queries = []
    for c in components:
        if not c["version"]:
            continue
        k = (c["name"], c["version"], c["ecosystem"])
        if k in keys:
            continue
        keys.append(k)
        queries.append({"package": {"name": c["name"], "ecosystem": c["ecosystem"]}, "version": c["version"]})
    ids_by_key = {}
    for i in range(0, len(queries), BATCH):
        chunk = queries[i:i + BATCH]
        res = fetch("/querybatch", {"queries": chunk})
        results = res.get("results", [])
        if len(results) != len(chunk):
            raise RuntimeError(f"OSV answered {len(results)} results for {len(chunk)} queries")
        for k, r in zip(keys[i:i + BATCH], results):
            ids = [v["id"] for v in r.get("vulns", [])]
            token = r.get("next_page_token")
            while token:   # more than one page of advisories for one component
                more = fetch("/querybatch", {"queries": [{"package": {"name": k[0], "ecosystem": k[2]}, "version": k[1], "page_token": token}]})
                rr = more.get("results", [{}])[0]
                ids += [v["id"] for v in rr.get("vulns", [])]
                token = rr.get("next_page_token")
            ids_by_key[k] = ids
    details = {}
    out = {}
    for k, ids in ids_by_key.items():
        vulns = []
        for vid in ids:
            if vid not in details:
                details[vid] = fetch(f"/vulns/{vid}")
            vulns.append(details[vid])
        out[k] = collapse(vulns)
    return out


def collapse(vulns: list) -> list:
    """One entry per advisory: ids that are aliases of each other (PYSEC/GHSA/CVE for the same issue) are merged,
    the GHSA id leads, then CVE, then the rest."""
    groups = []
    for v in vulns:
        names = {v["id"], *v.get("aliases", [])}
        for g in groups:
            if g["names"] & names:
                g["names"] |= names
                g["vulns"].append(v)
                break
        else:
            groups.append({"names": set(names), "vulns": [v]})
    out = []
    for g in groups:
        lead = sorted(g["names"], key=lambda s: (0 if s.startswith("GHSA-") else 1 if s.startswith("CVE-") else 2 if s.startswith("RUSTSEC-") else 3, s))
        v = next((x for x in g["vulns"] if x["id"] == lead[0]), g["vulns"][0])
        out.append({"id": lead[0], "aliases": lead[1:], "summary": (v.get("summary") or (v.get("details") or "").split("\n")[0])[:160],
                    "fixed": fixed_versions(g["vulns"]), "severity": severity(v)})
    return sorted(out, key=lambda x: x["id"])


def fixed_versions(vulns: list) -> list:
    fx = set()
    for v in vulns:
        for a in v.get("affected", []):
            for r in a.get("ranges", []):
                for e in r.get("events", []):
                    if e.get("fixed"):
                        fx.add(e["fixed"])
    return sorted(fx, key=_verkey)


def _verkey(s: str):
    return tuple(int(p) if p.isdigit() else -1 for p in re.split(r"[.\-]", s))


def severity(v: dict) -> str:
    for s in v.get("severity", []):
        if s.get("type", "").startswith("CVSS") and s.get("score"):
            return s["score"].split("/")[0]
    db = v.get("database_specific") or {}
    return str(db.get("severity") or "")


# ---------------------------------------------------------------- judgement

def load_accepted(path: str) -> dict:
    """{key: {component, reason, until?}}; the key is an advisory id (one advisory of one component) or `name@version`
    (every advisory of that one version of a component, for a version that cannot move yet). A missing file means
    nothing is accepted."""
    if not path or not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    acc = d.get("accepted", d)
    for vid, e in acc.items():
        if not isinstance(e, dict) or not e.get("component") or not e.get("reason"):
            raise ValueError(f"accepted entry {vid} needs component and reason")
        if e.get("until"):
            _dt.date.fromisoformat(e["until"])
    return acc


def accepted_for(acc: dict, vid: str, aliases: list, name: str, today=None, version=None) -> dict:
    """The accepted entry that covers this advisory for this component, if it is still valid."""
    today = today or _dt.date.today()
    for k in [vid, *aliases, f"{norm_py(name)}@{version}" if version else None]:
        e = acc.get(k) if k else None
        if e and norm_py(e["component"]) == norm_py(name):
            if e.get("until") and _dt.date.fromisoformat(e["until"]) < today:
                return {}
            return e
    return {}


def judge(components: list, results: dict, acc: dict, today=None) -> list:
    """One finding per (component, version, source, advisory)."""
    out = []
    for c in components:
        if not c["version"]:
            continue
        for v in results.get((c["name"], c["version"], c["ecosystem"]), []):
            e = accepted_for(acc, v["id"], v["aliases"], c["name"], today, c["version"])
            out.append({**c, **v, "accepted": bool(e), "reason": e.get("reason", "")})
    return out


def verdict(findings: list) -> int:
    return 1 if any(not f["accepted"] for f in findings) else 0


def render(components: list, findings: list, read: list, missing: list, when=None) -> str:
    when = when or _dt.datetime.now().strftime("%d.%m.%Y %H:%M")
    lines = [f"# Third-party check ({when})", "",
             "Every component with a version was asked at OSV (https://osv.dev). Sources read:"]
    lines += [f"- {s}" for s in read]
    if missing:
        lines += ["", "Sources not found:"] + [f"- {s}" for s in missing]
    open_f = [f for f in findings if not f["accepted"]]
    acc_f = [f for f in findings if f["accepted"]]
    checked = sorted({(c["name"], c["version"], c["ecosystem"]) for c in components if c["version"]})
    lines += ["", f"Components checked: {len(checked)} distinct (name, version) pairs from {len(components)} entries; "
              f"advisories: {len(open_f)} open, {len(acc_f)} accepted.", ""]
    if open_f:
        lines += ["## Open advisories", "", "| Component | Version | Where | Advisory | Severity | Fixed in | Summary |", "|---|---|---|---|---|---|---|"]
        for f in open_f:
            lines.append(f"| {f['name']} | {f['version']} | {f['where']} | {f['id']}{(' (' + ', '.join(f['aliases']) + ')') if f['aliases'] else ''} | "
                         f"{f['severity']} | {', '.join(f['fixed']) or 'none listed'} | {f['summary'].replace('|', '/')} |")
        lines.append("")
    if acc_f:
        lines += ["## Accepted advisories (read and judged harmless for BYTE, see tools/third_party_accepted.json)", "",
                  "| Component | Version | Where | Advisory | Reason |", "|---|---|---|---|---|"]
        for f in acc_f:
            lines.append(f"| {f['name']} | {f['version']} | {f['where']} | {f['id']} | {f['reason'].replace('|', '/')} |")
        lines.append("")
    lines += ["## Components", "", "| Component | Version | Ecosystem | Where | Advisories |", "|---|---|---|---|---|"]
    for c in components:
        n = sum(1 for f in findings if (f["name"], f["version"], f["where"]) == (c["name"], c["version"], c["where"]))
        lines.append(f"| {c['name']} | {c['version'] or '(no version pinned)'} | {c['ecosystem']} | {c['where']} | {n or '–'} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--app", default=APP_DEFAULT, help="byte-app checkout (Cargo.lock, node_runtime.py)")
    ap.add_argument("--apk-zip", help="a built py-<abi>.zip of the APK (dist-info folders)")
    ap.add_argument("--no-installed", action="store_true", help="do not read the packages installed here")
    ap.add_argument("--accepted", default=ACCEPTED_DEFAULT, help="accepted advisories (JSON)")
    ap.add_argument("--report", help="write the Markdown report here")
    ap.add_argument("--json", action="store_true", help="print the findings as JSON")
    ap.add_argument("--list", action="store_true", help="only list the components, no OSV call")
    a = ap.parse_args(argv)
    comps, read, missing = collect(app=a.app, apk_zip=a.apk_zip, with_installed=not a.no_installed)
    if a.list:
        for c in comps:
            print(f"{c['ecosystem']:10} {c['name']:32} {c['version'] or '-':14} {c['where']}")
        print(f"{len(comps)} entries; sources read {len(read)}, missing {len(missing)}")
        return 0 if not missing else 2
    try:
        acc = load_accepted(a.accepted)
        results = query_osv(comps)
    except (urllib.error.URLError, RuntimeError, ValueError, OSError, json.JSONDecodeError) as e:
        print(f"third-party check failed: {e}", file=sys.stderr)
        return 2
    findings = judge(comps, results, acc)
    text = render(comps, findings, read, missing)
    if a.report:
        with open(a.report, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    if a.json:
        print(json.dumps({"components": comps, "findings": findings, "read": read, "missing": missing}, ensure_ascii=False, indent=1))
    else:
        print(text)
    return verdict(findings) if not missing else 2


if __name__ == "__main__":
    sys.exit(main())
