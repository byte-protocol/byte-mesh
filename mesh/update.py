"""Open updates for the BYTE network (own update channel, no app store, no release key: docs/UPDATE.md, docs/UPDATE-OPEN.md).

A version is a manifest {"body": <canonical JSON text>, "sig": <Ed25519 signature over b"BYTE-update|" + body>,
"pub": <key of its publisher>}. Body: serial (rising per publisher), latest_app, apk_url, apk_sha256, apk_size (Android),
files (per platform windows/linux/linux-armv7/android: url, sha256, size; desktop = a zip bundle with the program and the
node code), issued, and since 0.59 optionally source (the source archive everybody rebuilds from), commit, parent, rules,
name. min_app/min_proto are still written for nodes up to 0.58 and are never enforced any more.

owner 15.12.2026 18:23: anybody may publish a version, anybody may rebuild it and sign that the same file comes out
(mesh/versions.py), every device decides itself whom it follows and what it installs; nobody is forced, no key has a
special role. 18:24: a device follows the known publishers out of the box; a version without a signature of somebody it
follows is shown as «not checked» and never loaded or installed by itself; installing it by hand needs a clear warning;
nothing installs without the user's decision. Tampered manifests and files are discarded as before.

16.12.2026 (task b278, «is it really neutral?»): the code holds NO key any more. The start list a new device follows is
the data file mesh/start_follow.json that ships with the source tree (START_FILE): every fork edits it, every entry is
equal, an empty or missing file means «follow nobody». The user confirms or changes it at the first start
(follow_source "start" until the user touched the list, then "own"; follow_nobody()). The device also sees who rebuilt
the very version it runs (suggested()) and may follow them with one tap: the follow list grows from the network, not
from a file. The one key constant left, LEGACY_PUB, only names the signer of manifests WITHOUT a "pub" field (versions up
to 0.58) so they can still be read; it is followed only if the start file says so. Android: the manifest may carry
"unsigned" = {android: sha256 of the APK before signing}; rebuilders with their own signing key compare that
(versions.outcome), because Android forces one signing key per app id (docs/UPDATE-OPEN.md section 10).

No network lock: no manifest can pause a device's neighbour links (the minimum-version gate is gone since 0.59).

31.12.2026 (task 8e40, owner 16:38: «either the app can install an update or it cannot, as simple as that»): the
publishers that came with the build (start list) and the own devices are TRUSTED by themselves: their versions get a plain
«Install» (state "check" or "recommended" -> `plain`), no warning, no «details». The user may still switch a shipped
publisher off (unfollow, «follow nobody»): that is remembered in `muted`, so an unfollowed start key stays off across
builds, while a device that never touched the list follows the build's list. Strangers keep the warning. A second source
besides BYTE: the releases of a GitHub repository (`github_on`, off by default until the repositories are public; the
manifest asset `byte-update.json` is checked exactly like one from a neighbour: signature, size, SHA-256).

0.181 (task de75, owner 31.12.2026 22:00; replaces the two channels Stable/Test of 0.170): ONE switch, «Receive beta
versions» (`UpdateState.beta`, default off). A version carries `channel` in its signed body ("beta" = a beta version,
published as a GitHub pre-release; absent or "stable" = a finished release; "test" = the word of 0.170-0.180 builds, read
as beta). With the switch off a device never takes a beta version as its target, whichever way it came (GitHub or a BYTE
neighbour); switched on it takes beta versions at once. Both run on the ONE main network: no test network, no own genesis.
The GitHub source asks `/releases/latest` with the switch off (GitHub's newest full release, never a pre-release) and the
release list with it on (the newest release that is not a draft, pre-releases included). Switched off again, the next
stable version replaces the beta version (Android never goes back to an older version; the wallet stays). A device of
0.170-0.180 that chose the Test channel comes over as beta = on (update.json `channel: test`, config `update_channel`).
"""
import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from . import versions
from .crypto import SigningKey, canonical, verify
from .link import PeerOutdated, UpdateRequired   # noqa: F401  raised by the handshake (layer 2), re-exported here

APP_VERSION_NAME = "0.182"   # THE version of every BYTE app (Windows, Linux, Android, ESP32, web, docs); "1.0" is the owner's call
PROTOCOL = 1         # raise on an incompatible protocol change
# Signer of manifests without a "pub" field (versions up to 0.58 had no publisher field). Only for READING those old
# manifests; it has no role in what a device follows or installs (task b278). Nodes may set config "update_pub".
LEGACY_PUB = "f6c6ab12a8b3080f2518f91f22cfcfd6e810aafbf0c0b8dc937ef63e32e1992a"
# The start list: whom a new device follows for updates until its user changes it (like a Bitcoin Core user takes the
# builders of the release they downloaded). It is DATA in the source tree, not a key in the code: a fork edits the file,
# the build ships it, every rebuilder of the same source confirms the same file. Every entry is equal; no entry, no list.
START_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "start_follow.json")
AUTO = ("off", "recommended", "trusted")   # «install by itself»: never / versions rebuilt by somebody followed / every plain (trusted) version
# GitHub releases as a second source (task 8e40): the public API without a token; the release's asset `byte-update.json` is
# the same signed manifest as in a release folder, the other assets carry the names the manifest's `url` fields say.
GITHUB_API = "https://api.github.com"
DEFAULT_GITHUB_REPO = "byte-protocol/byte-app"   # config update_github overrides; the switch itself is the user's (github_on)
GITHUB_MANIFEST = "byte-update.json"
GITHUB_MAX_JSON = 256 * 1024
BETA = "beta"   # a version's `channel` in the signed body (task de75): "beta" = pre-release, absent / "stable" = finished release
LEGACY_BETA = "test"   # the word of 0.170-0.180 manifests (task 1084): read as beta, never written again
APK_MAX = 200 * 1024 * 1024
BUNDLE_MAX = 400 * 1024 * 1024
PART = 192 * 1024     # one piece of an update file over a BYTE link (upd_get / upd_part)
PLATFORMS = ("android", "windows", "linux", "linux-armv7")   # linux = x86_64 desktop, linux-armv7 = ARM phones (Alpine/musl)
# Rate of change per network line for STRANGERS (security audit 6373 F5, task 3812): a line keeps one stranger's version
# (one line, one voice); replacing that voice (another key, or the same key with a higher serial) costs one token of a
# bucket per line, STRANGER_BURST tokens, one back every STRANGER_REFILL_S. Two keys alternating on one line made every
# manifest «news»: every node rewrote update.json and forwarded at the sender's rate over the free control channel. A
# followed publisher, an own device or a contact is never rated (a real release still crosses the network in seconds);
# a stranger's first voice on a quiet line passes at once; a stranger releasing twice within a minute passes too (burst).
STRANGER_BURST = 3
STRANGER_REFILL_S = 20.0
LINES_MAX = 10000      # lines remembered for the rate (a line is a connection or a network, never a key): memory bound only
SAVE_DEBOUNCE_S = 3.0  # update.json is written at most this often for news from the network (coalesced); a tap writes at once


def version_code(name) -> int:
    """Whole number for comparisons and android:versionCode: "0.5" -> 5, "0.99" -> 99, "0.100" -> 100, "1.0" -> 1000
    (always rising; up to 0.99 the code was major*100+minor, which gave 0.100 and 1.0 the same number, task 1999)."""
    major, minor = (int(x) for x in str(name).split("."))
    return major * 1000 + minor


def version_name(code) -> str:
    """Shown version of a version code: 5 -> "0.5", 100 -> "0.100", 1000 -> "1.0"."""
    return f"{int(code) // 1000}.{int(code) % 1000}"


TRANSFER_APP = 47   # first version whose update load runs over mesh/transfer.py (fixed pieces, resume)
APP_VERSION = version_code(APP_VERSION_NAME)   # = android:versionCode of the APK and the "app" of the handshake


def installed_apk():
    """Path of the APK this Android app was installed from (base.apk next to lib/<abi>/ of the interpreter libbytepy.so),
    or "" off Android / unknown. Read only; the SHA-256 against the signed manifest decides whether it is served."""
    exe = os.path.realpath(sys.executable or "")
    d = os.path.dirname(os.path.dirname(os.path.dirname(exe)))   # /data/app/org.bytenet.app-xxx/lib/arm64/libbytepy.so
    p = os.path.join(d, "base.apk")
    return p if exe.endswith(".so") and os.path.isfile(p) else ""


def this_platform(cfg=None):
    """Which artifact this device installs: config update_platform (or the app's platform, the Android app writes
    "platform": "android"), else Android when the interpreter runs on Android, else the operating system of the node.
    12.12.2026 (task e578): the phones guessed from the CPU (armv7 -> linux-armv7 zip, aarch64 -> linux zip) and so never
    loaded the APK; the installer never came although the manifest was known."""
    c = cfg or {}
    p = c.get("update_platform") or c.get("platform")
    if p in PLATFORMS:
        return p
    if hasattr(sys, "getandroidapilevel") or os.environ.get("ANDROID_ROOT") or os.environ.get("ANDROID_DATA"):
        return "android"
    if sys.platform.startswith("win"):
        return "windows"
    import platform
    m = platform.machine().lower()
    return "linux-armv7" if m.startswith("arm") else "linux"   # never an x86 bundle on ARM; aarch64 phones with Linux: set update_platform



def version_id(pub: str, body: str) -> str:
    """Id of a version: hash of its publisher and its signed body. «0.59» is only a label, two publishers may both use it."""
    return hashlib.sha256(b"BYTE-version|" + pub.encode() + b"|" + body.encode()).hexdigest()


def start_follow(path=None) -> dict:
    """The start list of this build: {publisher or builder id: label} from mesh/start_follow.json (a JSON list of
    {"id", "label"} or a dict id -> label). Missing, empty or broken file = follow nobody. Pure data, no key in code."""
    try:
        with open(path or START_FILE, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    items = d.items() if isinstance(d, dict) else [(x.get("id"), x.get("label", "")) for x in d if isinstance(x, dict)]
    return {k: str(v)[:40] for k, v in items if isinstance(k, str) and len(k) == 64}


def retire_text(r: dict) -> bytes:
    return b"BYTE-retire|" + canonical({k: r[k] for k in ("pub", "t", "successor", "note")})


def sign_retire(key: SigningKey, successor=None, note="", t=None) -> dict:
    """«This key signs no more versions» (variant B of the update review, task 85ad/5194): signed by the key itself. An
    optional successor (a key id) is SUGGESTED to the devices that followed it; they follow it only with a tap."""
    if successor is not None and not (isinstance(successor, str) and len(successor) == 64):
        raise ValueError("successor: a key id or null")
    r = {"pub": key.id, "t": int(time.time() if t is None else t), "successor": successor, "note": str(note or "")[:160]}
    r["sig"] = key.sign(retire_text(r))
    return r


def check_retire(r) -> bool:
    try:
        return (isinstance(r, dict) and isinstance(r["pub"], str) and len(r["pub"]) == 64 and type(r["t"]) is int
                and (r["successor"] is None or (isinstance(r["successor"], str) and len(r["successor"]) == 64))
                and isinstance(r["note"], str) and len(r["note"]) <= 160 and verify(r["pub"], retire_text(r), r["sig"]))
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def _unsigned_ok(u) -> bool:
    return (isinstance(u, dict) and all(k in PLATFORMS and isinstance(v, str) and len(v) == 64 for k, v in u.items()))


def sign_manifest(key: SigningKey, serial, min_app, min_proto, latest_app, apk_url="", apk_sha256="",
                  apk_size=0, issued=None, files=None, source=None, commit="", parent="", rules=(), name="",
                  unsigned=None, channel="") -> dict:
    """A version, signed by its publisher (any key: owner 15.12.2026 18:23, nobody holds a release key any more).
    source = {"url", "sha256", "size"} of the source archive everybody rebuilds from (tools/source_archive.py), commit,
    parent = id of the version it builds on, rules = ledger rules it can switch on (mesh/versions.py), name = shown label,
    unsigned = {"android": sha256 of the APK BEFORE signing} (the file every rebuilder gets, whatever app key they sign
    with: Android forces one signing key per app id, so the signed APK can never be the same for two publishers).
    channel = "beta" for a beta version (GitHub pre-release; only devices with «Receive beta versions» on take it as their
    target, nodes before 0.170 do not know the field and treat it like any version), "" or "stable" = a finished release.
    The new fields are only written when given and sit outside "files", so nodes up to 0.58 still read the manifest."""
    b = {"serial": serial, "min_app": min_app, "min_proto": min_proto, "latest_app": latest_app,
         "apk_url": apk_url, "apk_sha256": apk_sha256, "apk_size": apk_size, "files": files or {},
         "issued": int(issued if issued is not None else time.time())}
    if channel == "stable":
        channel = ""   # the default needs no field (a manifest of an older build reads the same)
    if channel not in ("", BETA):
        raise ValueError("channel must be stable or beta")
    for k, v in (("source", source), ("commit", commit), ("parent", parent), ("name", name), ("unsigned", unsigned),
                 ("channel", channel)):
        if v:
            b[k] = v
    if rules:
        b["rules"] = sorted(set(rules))
    body = canonical(b).decode()
    return {"body": body, "sig": key.sign(b"BYTE-update|" + body.encode()), "pub": key.id}


def _file_ok(v) -> bool:
    return (isinstance(v, dict) and type(v.get("size")) is int and v["size"] >= 0 and isinstance(v.get("url"), str)
            and isinstance(v.get("sha256"), str))


def open_manifest(m, pub=LEGACY_PUB):
    """Returns the body (dict) if the signature of its publisher is valid and the fields make sense, otherwise None.
    The publisher is the key in m["pub"]; a manifest without it (signed up to 0.58) is read with `pub`. The body gets
    "publisher" and "id" (version_id) added; which publisher a device follows is its own choice (UpdateState.follow)."""
    try:
        body, sig = m["body"], m["sig"]
        signer = m.get("pub") or pub
        if not isinstance(signer, str) or len(signer) != 64:
            return None
        if not isinstance(body, str) or len(body) > 8192 or not verify(signer, b"BYTE-update|" + body.encode(), sig):
            return None
        b = json.loads(body)
        for k in ("serial", "min_app", "min_proto", "latest_app", "apk_size"):
            if type(b[k]) is not int or b[k] < 0:
                return None
        if not isinstance(b["apk_url"], str) or not isinstance(b["apk_sha256"], str):
            return None
        files = b.get("files", {})
        if not isinstance(files, dict) or any(k not in PLATFORMS or not _file_ok(v) for k, v in files.items()):
            return None
        if "source" in b and not _file_ok(b["source"]):
            return None
        if "unsigned" in b and not _unsigned_ok(b["unsigned"]):
            return None
        if any(not isinstance(b.get(k, ""), str) or len(b.get(k, "")) > 64 for k in ("commit", "parent", "name")):
            return None
        rules = b.get("rules", [])
        if not isinstance(rules, list) or any(not isinstance(r, str) or not 0 < len(r) <= 40 for r in rules):
            return None
        ch = b.get("channel", "")
        if not isinstance(ch, str) or ch not in ("", "stable", BETA, LEGACY_BETA):
            return None
        b["files"], b["rules"], b["channel"] = files, rules, (BETA if ch == LEGACY_BETA else ch or "stable")
        b["publisher"], b["id"] = signer, version_id(signer, body)
        return b
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def version_of(b) -> dict:
    """The version as mesh/versions.py judges it: files = {platform: {sha256, size}}, the source archive as "source"."""
    files = {p: {"sha256": f["sha256"], "size": f["size"]} for p, f in b["files"].items()}
    if not files.get("android") and b["apk_sha256"]:
        files["android"] = {"sha256": b["apk_sha256"], "size": b["apk_size"]}
    if b.get("source"):
        files["source"] = {"sha256": b["source"]["sha256"], "size": b["source"]["size"]}
    for p, h in (b.get("unsigned") or {}).items():   # the file before the app signature (Android): what rebuilders compare
        files[p + "-unsigned"] = {"sha256": h, "size": 0}
    return {"id": b["id"], "publisher": b["publisher"], "name": b.get("name") or version_name(b["latest_app"]),
            "commit": b.get("commit", ""), "parent": b.get("parent", ""), "rules": b.get("rules", []), "files": files,
            "t": b["issued"], "serial": b["serial"], "latest_app": b["latest_app"]}


def below_minimum(app, proto, body) -> bool:
    """Only shown, never enforced: since 0.59 no manifest can cut a device off the network (owner 15.12.2026 18:23)."""
    return bool(body) and (app < body["min_app"] or proto < body["min_proto"])


def _ssl():
    """TLS roots for https downloads (GitHub releases, update_url): the system store plus the shipped Mozilla bundle, like the
    internet exit (0.173: the Python inside the Android app has no system store, the phone's GitHub check failed with
    CERTIFICATE_VERIFY_FAILED on 31.12.2026)."""
    try:
        from .internet_exit import ssl_context   # noqa: PLC0415  a service like this one; lazy, no import cycle at load
        return ssl_context()
    except Exception:   # noqa: BLE001  without the helper the default verification stays
        return None


def short(k) -> str:
    """A key as the app may show it when it has no name: «key f6c6ab…2a» (never a network name of a stranger)."""
    return f"key {k[:6]}…{k[-2:]}"


class UpdateState:
    """Every version this device knows (one per publisher: its highest serial), the device's OWN follow list, the rebuild
    notes, and the target = the version this device loads. Persisted; thread-safe.

    owner 15.12.2026 18:23 + 18:24: no release key, no list of who may release. Anybody publishes, anybody rebuilds and
    signs «same file» (mesh/versions.py). Out of the box a device follows the publishers that came with its version (today
    the key that signed every release up to 0.58, one publisher among many); a version of somebody it does not follow is
    shown as «not checked» and never loaded or installed by itself; installing it is a tap after a clear warning. Nothing
    installs without the user: a tap, or the user's own switch «install recommended versions by itself».
    """

    def __init__(self, data_dir=None, pub=LEGACY_PUB, app=APP_VERSION, proto=PROTOCOL, platform=None, start=None):
        self.pub, self.app, self.proto = pub, app, proto   # pub: publisher of manifests without a "pub" field (up to 0.58)
        self.start = dict(start) if start is not None else start_follow()   # the build's start list (data, not code)
        self.follow_source = "start"   # "start" until the user touched the list, then "own" (the first-start choice)
        self.platform = platform or this_platform()
        self.ready = None
        self.data_dir = data_dir
        self.path = os.path.join(data_dir, "update.json") if data_dir else None
        self.lock = threading.RLock()
        self.versions = {}        # version id -> {"m": manifest, "b": body}
        self.stranger = {}        # network line -> version id of a publisher nobody here knows (one line, one voice)
        self.rebuilds = {}        # (version id, builder) -> rebuild note
        self.note_line = {}       # builder -> network line its note came over (counts, never names)
        self.stranger_note = {}   # (version id, line) -> builder of a stranger's note (one line, one voice)
        self.line_rate = {}       # network line -> [tokens, time of the last refill] for stranger replacements (task 3812)
        self._saved_at = 0.0      # monotonic time of the last write of update.json; _save_timer = a coalesced write pending
        self._save_timer = None
        self.follow = dict(self.start)   # whom this device follows for updates: id -> own label (starts as the start list)
        self.muted = set()        # start-list keys the user switched off (unfollow / «follow nobody»): not trusted by themselves
        self.github_on = False    # the user's switch: also ask the GitHub releases of github_repo (off until the repos are public)
        self.github_repo = DEFAULT_GITHUB_REPO
        self.github_api = GITHUB_API   # tests point it at a local stand-in
        self.github_last = {}     # {"t": time of the last ask, "tag": release found, "prerelease": bool, "error": text}
        self.beta = False         # «Receive beta versions» (task de75): on = beta versions (pre-releases) are targets too
        self.beta_set = False     # the file or the user set it (else the node may preset it from config update_beta)
        self.retired = {}         # key id -> its signed retirement (sign_retire): it signs no more versions, never a target again
        self.retired_follow = {}  # key id -> label: keys this device FOLLOWED when they retired (the app shows the successor)
        self.chosen = None        # a version the user picked by hand (also one of «Other versions»)
        self.install_ok = set()   # versions the user tapped «Install» for
        self.auto = "off"         # "recommended": the user lets versions rebuilt by somebody it follows install by themselves
        self.skip = set()         # «Skip this version»
        self.gift = "everyone"    # whom this device gives copies to for free, directly (everyone / contacts / own / off)
        self.who = lambda: (set(), set())   # node: (own devices, contacts)
        self.target = None
        self.manifest = None
        self.body = None
        self.apk_path = None
        self.loaded = None        # desktop bundle loaded and checked, waiting for the user's «Install»
        self.error = None
        self.release_dir = None   # config update_dir: a folder with a signed byte-update.json and its files (a publisher)
        self.peer = None          # progress of a download over a BYTE link: {"from", "got", "size"}
        self._served = {}         # (version id, platform) -> path of a checked file this node hands to neighbours
        if self.path and os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    self._load(json.load(f))
            except (OSError, ValueError, TypeError, AttributeError):
                pass
            self.resume(os.path.join(data_dir, "update"))

    # ---------- what this device knows and follows ----------
    def _load(self, d):
        if "body" in d:   # update.json up to 0.58: just the one manifest
            self.offer(d)
            return
        if isinstance(d.get("follow"), dict):
            self.follow = {k: str(v) for k, v in d["follow"].items() if isinstance(k, str) and len(k) == 64}
            self.follow_source = "own" if d.get("follow_source") == "own" else "start"
            if self.follow_source == "start" and self.follow != self.start:   # a build with another start list: take it
                self.follow = dict(self.start)
        # muted: start keys switched off by the user. A file of a build before 0.168 has none: the build's list is trusted
        # again (task 8e40: a phone that chose «nobody» on 0.138 showed every release as «nobody you follow checked it»)
        self.muted = set(x for x in d.get("muted", []) if isinstance(x, str) and len(x) == 64)
        self.github_on = bool(d.get("github"))
        if "beta" in d:
            self.beta, self.beta_set = bool(d["beta"]), True
        elif d.get("channel") in ("stable", LEGACY_BETA):   # a file of 0.170-0.180: the Test channel becomes beta = on
            self.beta, self.beta_set = d["channel"] == LEGACY_BETA, True
        self.chosen = d.get("chosen") if isinstance(d.get("chosen"), str) else None
        self.retired_follow = {k: str(v) for k, v in (d.get("retired_follow") or {}).items() if isinstance(k, str) and len(k) == 64}
        for r in d.get("retired", []):
            self.take_retire(r, save=False)
        self.install_ok = set(x for x in d.get("install", []) if isinstance(x, str))
        self.skip = set(x for x in d.get("skip", []) if isinstance(x, str))
        self.auto = d.get("auto") if d.get("auto") in AUTO else "off"
        self.gift = d.get("gift") if d.get("gift") in versions.GIFT_POLICIES else "everyone"
        for m in d.get("versions", []):
            self.offer(m, save=False)
        for r in d.get("rebuilds", []):
            self.add_rebuild(r, save=False)
        self._pick()

    def _line_ok(self, line) -> bool:
        """May this network line replace its stranger voice now? Takes a token from the line's bucket (task 3812).
        Local input (no line: the user's own fetch, the file on disk) is never rated."""
        if line is None:
            return True
        now = time.monotonic()
        b = self.line_rate.get(line)
        if b is None:
            if len(self.line_rate) >= LINES_MAX:   # forget the line idle the longest
                del self.line_rate[min(self.line_rate, key=lambda ln: self.line_rate[ln][1])]
            b = self.line_rate[line] = [float(STRANGER_BURST), now]
        tokens = min(float(STRANGER_BURST), b[0] + (now - b[1]) / STRANGER_REFILL_S)
        b[1] = now
        if tokens < 1.0:
            b[0] = tokens
            return False
        b[0] = tokens - 1.0
        return True

    def save(self, soon=False):
        """Writes update.json. `soon` (news from the network): coalesced, at most one write per SAVE_DEBOUNCE_S (task 3812:
        a flood of manifests rewrote the file per message); the user's own choices and local loads write at once."""
        if not self.path:
            return
        with self.lock:
            if soon:
                wait = self._saved_at + SAVE_DEBOUNCE_S - time.monotonic()
                if wait > 0:
                    if self._save_timer is None:
                        self._save_timer = threading.Timer(wait, self._save_now)
                        self._save_timer.daemon = True
                        self._save_timer.start()
                    return
        self._save_now()

    def flush(self):
        """Writes a pending coalesced save now (shutdown, tests)."""
        with self.lock:
            pending = self._save_timer is not None
        if pending:
            self._save_now()

    def _save_now(self):
        if not self.path:
            return
        with self.lock:
            if self._save_timer is not None:
                self._save_timer.cancel()
                self._save_timer = None
            self._saved_at = time.monotonic()
            d = {"v": 2, "follow": self.follow, "follow_source": self.follow_source, "chosen": self.chosen, "install": sorted(self.install_ok),
                 "skip": sorted(self.skip), "auto": self.auto, "gift": self.gift, "muted": sorted(self.muted), "github": self.github_on,
                 "beta": self.beta,
                 "retired": list(self.retired.values()), "retired_follow": self.retired_follow,
                 "versions": [x["m"] for v, x in self.versions.items() if v not in self.stranger.values()],
                 "rebuilds": [r for (v, _b), r in self.rebuilds.items() if v in self.versions]}
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(d, f)
            os.replace(tmp, self.path)

    def followed(self):
        """Whom this device trusts for updates: its own list plus every start-list key it has not switched off (task 8e40:
        the publishers that came with the build are trusted by themselves, like the builders of the release a Bitcoin
        Core user downloaded; «follow nobody» or an unfollow mutes them)."""
        out = {k: v for k, v in self.start.items() if k not in self.muted}
        out.update(self.follow)
        return out

    def trust(self):
        own, contacts = self.who()
        return versions.Trust(follow=set(self.followed()), own=set(own), contacts=set(contacts), line=self.note_line)

    def plain(self, vid) -> bool:
        """May the app offer this version with a plain «Install» (no warning)? A followed or own publisher's version that
        nobody known found different: "recommended" or "check". Strangers and «different» keep the warning."""
        j = self.judge(vid) if vid else None
        return bool(j) and j["state"] in ("recommended", "check")

    def known(self, k) -> bool:
        return self.trust().known(k)

    def judge(self, vid):
        x = self.versions.get(vid)
        if not x:
            return None
        notes = [r for (v, _b), r in list(self.rebuilds.items()) if v == vid]
        j = versions.judge(version_of(x["b"]), notes, self.trust(), self.platform)
        if x["b"]["publisher"] in self.retired:   # a retired key: its versions stay known, but are «not checked» and never a target
            j["state"] = "other"
            j["retired"] = True
        return j

    def _pick(self):
        """The target: the version the user picked by hand while it is newer than this app; else the newest version of a
        followed publisher that nobody this device knows found different (recommended before «not rebuilt yet»); else the
        newest followed version at all (for «up to date»). A stranger's version is never the target by itself."""
        with self.lock:
            best, score = None, None
            for vid, x in self.versions.items():
                b, j = x["b"], self.judge(vid)
                newer = b["latest_app"] > self.app
                if vid == self.chosen and newer:
                    s = (3, 0, b["latest_app"], b["serial"])
                elif j["state"] in ("recommended", "check") and vid not in self.skip and self.allowed(vid):
                    s = (2 if newer else 1, j["state"] == "recommended", b["latest_app"], b["serial"])
                else:
                    continue
                if score is None or s > score:
                    best, score = vid, s
            if best != self.target:
                self.ready, self.loaded = None, None
                if self.apk_path and not (best and os.path.basename(self.apk_path) == self._final_name(self.versions[best]["b"], "apk")):
                    self.apk_path = None
            self.target = best
            x = self.versions.get(best)
            self.manifest = x["m"] if x else None
            self.body = x["b"] if x else None
        return best

    def offer(self, m, line=None, save=True) -> bool:
        """Takes a version if its publisher's signature is valid and it is newer than the one known of that publisher.
        A publisher nobody here knows (not followed, no own device, no contact) keeps one version per network line: a
        thousand keys behind one connection are one line. True = news."""
        b = open_manifest(m, self.pub)
        if b is None:
            return False
        vid, p = b["id"], b["publisher"]
        with self.lock:
            if vid in self.versions:
                return False
            if p in self.retired:   # a retired key signs no more versions: a manifest after its retirement is dropped
                return False
            old = [v for v, x in self.versions.items() if x["b"]["publisher"] == p]
            if any(self.versions[v]["b"]["serial"] >= b["serial"] for v in old):
                return False
            stranger = not self.known(p)
            if stranger:
                ln = line or "k:" + p
                # replacing the line's voice (another key, or this key's next serial) is rated per line (task 3812)
                if (old or self.stranger.get(ln) in self.versions) and not self._line_ok(line):
                    return False
            for v in old:
                self._forget(v)
            if stranger:
                if self.stranger.get(ln) in self.versions:
                    self._forget(self.stranger[ln])
                self.stranger[ln] = vid
            self.versions[vid] = {"m": {"body": m["body"], "sig": m["sig"], "pub": p}, "b": b}
            self._pick()
        if save:
            self.save(soon=line is not None)
        return True

    def _forget(self, vid):
        self.versions.pop(vid, None)
        for k in [k for k in self.rebuilds if k[0] == vid]:
            del self.rebuilds[k]
        for ln in [ln for ln, v in self.stranger.items() if v == vid]:
            del self.stranger[ln]
        for k in [k for k in self._served if k[0] == vid]:
            del self._served[k]

    def add_rebuild(self, r, line=None, save=True) -> bool:
        """A rebuild note «I built version X myself and got these hashes» (mesh/versions.py). Kept for a version this device
        knows; a builder nobody here knows keeps one note per version and network line. True = news."""
        if not versions.check_rebuild(r):
            return False
        vid, bld = r["version"], r["builder"]
        with self.lock:
            if vid not in self.versions or self.rebuilds.get((vid, bld), {}).get("sig") == r["sig"]:
                return False
            if not self.known(bld):
                ln = line or "k:" + bld
                prev = self.stranger_note.get((vid, ln))
                if prev and prev != bld:
                    if not self._line_ok(line):   # a stranger's note replaced per line is rated like a version (task 3812)
                        return False
                    self.rebuilds.pop((vid, prev), None)
                self.stranger_note[(vid, ln)] = bld
                self.note_line[bld] = ln
            self.rebuilds[(vid, bld)] = r
            self._pick()
        if save:
            self.save(soon=line is not None)
        return True

    def notes(self, vid=None):
        return [r for (v, _b), r in list(self.rebuilds.items()) if vid is None or v == vid]

    def take_retire(self, r, save=True) -> bool:
        """A key's own retirement (sign_retire): from now on nothing of that key is a target, new manifests of it are dropped,
        and a device that followed it stops following and sees the suggested successor (a tap to follow, never by itself).
        Variant B of the update review (21.12.2026, the owner's yes 24.12.2026, task 5194). True = news."""
        if not check_retire(r):
            return False
        k = r["pub"]
        with self.lock:
            old = self.retired.get(k)
            if old and old["t"] >= r["t"]:
                return False
            self.retired[k] = r
            if k in self.follow:
                self.retired_follow[k] = self.follow.pop(k) or short(k)
                self.follow_source = "own"
            if self.chosen and self.chosen in self.versions and self.versions[self.chosen]["b"]["publisher"] == k:
                self.chosen = None
            self._pick()
        if save:
            self.save()
        return True

    def retirements(self):
        return list(self.retired.values())

    def retired_list(self):
        """For the app: the keys this device followed that retired, with the successor they named."""
        out = []
        for k, label in list(self.retired_follow.items()):
            r = self.retired.get(k) or {}
            succ = r.get("successor")
            out.append({"id": k, "label": label, "t": r.get("t"), "note": r.get("note", ""), "successor": succ,
                        "successor_label": self.label(succ) if succ else None, "successor_followed": bool(succ and succ in self.follow)})
        return out

    def sign_rebuild(self, key, vid, got, reviewed=False):
        """This device built version `vid` itself and got `got` = {platform: sha256} (with "source")."""
        x = self.versions.get(vid)
        if not x:
            raise ValueError("unknown version")
        r = versions.sign_rebuild(key, version_of(x["b"]), got, reviewed=reviewed, t=int(time.time()))
        if not versions.check_rebuild(r):
            raise ValueError("rebuild note: files must name platforms with a SHA-256 each, and the source archive")
        self.add_rebuild(r)
        return r

    def set_follow(self, k, on=True, label=""):
        if not (isinstance(k, str) and len(k) == 64):
            raise ValueError("not a key")
        with self.lock:
            if on:
                if k in self.retired:
                    raise ValueError("this key retired: it signs no more versions")
                self.muted.discard(k)
                self.follow[k] = str(label)[:40] or self.follow.get(k, "") or self.start.get(k, "")
                for rk in [rk for rk in self.retired_follow if (self.retired.get(rk) or {}).get("successor") == k]:
                    del self.retired_follow[rk]   # the successor is followed: the hint is done
                for ln in [ln for ln, v in self.stranger.items() if self.versions[v]["b"]["publisher"] == k]:
                    del self.stranger[ln]   # now known: no longer one voice of a line
            else:
                self.follow.pop(k, None)
                if k in self.start:
                    self.muted.add(k)   # a shipped key stays off until the user follows it again
            self.follow_source = "own"
            self._pick()
        self.save()

    def keep_start(self):
        """The user's first-start choice «keep the start list»: from now on it is the user's own list (a later build with
        another start file does not replace it any more)."""
        with self.lock:
            self.follow_source = "own"
        self.save()

    def follow_nobody(self):
        """The user's choice «follow nobody»: every version is «not checked», nothing is loaded or installed by itself,
        the user picks each one by hand after the warning."""
        with self.lock:
            self.follow = {}
            self.muted |= set(self.start)
            self.follow_source = "own"
            self._pick()
        self.save()

    def set_github(self, on: bool):
        """The user's switch: also ask the GitHub releases of `github_repo` (public API, no token; the device's address is
        seen by GitHub, so it is off by default and the app says so)."""
        self.github_on = bool(on)
        self.save()

    def set_beta(self, on):
        """The user's switch «Receive beta versions» (task de75): off takes finished releases only, on also beta versions
        (pre-releases), at once. The target is picked again: switched off, a beta target drops until the next stable version."""
        with self.lock:
            self.beta, self.beta_set = bool(on), True
            self._pick()
        self.save()

    def is_beta(self, vid) -> bool:
        x = self.versions.get(vid)
        return bool(x) and x["b"].get("channel") == BETA

    def allowed(self, vid) -> bool:
        """May this version be the target on this device: every version with the beta switch on, only stable ones with it off."""
        return self.beta or not self.is_beta(vid)

    def running(self):
        """Ids of the known versions that are THIS build (same commit label as mesh/build.json: «<app>/<mesh>»)."""
        try:
            from . import buildinfo
            b = buildinfo.current()
            label = f"{b['app']}/{b['mesh']}"
        except Exception:   # noqa: BLE001  no build id: nothing can be matched
            return []
        return [vid for vid, x in list(self.versions.items()) if x["b"].get("commit") and x["b"]["commit"] == label]

    def suggested(self):
        """Who rebuilt the version this device runs and got the same files (versions.judge «same_known» plus strangers by
        id): people the user may follow with one tap. The list comes from the network, not from a file; it never changes
        the follow list by itself. [{"id", "label", "reviewed"}], own devices and already followed left out."""
        own, _contacts = self.who()
        out, seen = [], set()
        ids = self.running()
        if self.target and self.target not in ids:
            ids.append(self.target)   # and the version this device is about to install
        for vid in ids:
            x = self.versions.get(vid)
            if not x:
                continue
            v = version_of(x["b"])
            fol = self.followed()
            for r in self.notes(vid):
                b = r["builder"]
                if b in seen or b in fol or b in own or b == v["publisher"]:
                    continue
                if versions.outcome(v, r, self.platform) == "same":
                    seen.add(b)
                    out.append({"id": b, "label": self.label(b), "reviewed": bool(r.get("reviewed"))})
        return out

    def choose(self, vid):
        """The user picks a version by hand (also one of «Other versions», after the warning); None = back to the own list."""
        with self.lock:
            if vid is not None and vid not in self.versions:
                raise ValueError("unknown version")
            self.chosen = vid
            if vid:
                self.skip.discard(vid)
            self._pick()
        self.save()

    def skip_version(self, vid):
        with self.lock:
            self.skip.add(vid)
            if self.chosen == vid:
                self.chosen = None
            self._pick()
        self.save()

    def set_auto(self, mode):
        if mode not in AUTO:
            raise ValueError("auto: " + " / ".join(AUTO))
        self.auto = mode
        self.save()

    def set_gift(self, mode):
        if mode not in versions.GIFT_POLICIES:
            raise ValueError("gift: " + " / ".join(versions.GIFT_POLICIES))
        self.gift = mode
        self.save()

    def may_install(self, vid=None) -> bool:
        """The user's decision: a tap on «Install» for this version, or its own switch for recommended versions."""
        vid = vid or self.target
        if not vid:
            return False
        if vid in self.install_ok:
            return True
        j = self.judge(vid)
        if self.auto == "trusted":   # the simple switch (0.168): every version the device would offer with a plain «Install»
            return bool(j) and j["state"] in ("recommended", "check")
        return self.auto == "recommended" and bool(j) and j["state"] == "recommended"

    def install(self, vid=None, dest_dir=None):
        """The user tapped «Install»: a loaded desktop bundle is staged now (the shell swaps it), else as soon as it is
        loaded. Android: the app hands the checked APK to the installer itself (this records the decision)."""
        vid = vid or self.target
        if not vid or vid not in self.versions:
            raise ValueError("unknown version")
        with self.lock:
            if vid != self.target:
                self.chosen = vid
                self._pick()
            self.install_ok.add(vid)
        self.save()
        if self.loaded and os.path.exists(self.loaded) and dest_dir:
            return self._done(self.loaded, "zip", dest_dir, self.body)
        return None

    # ---------- the network lock is gone ----------
    def required(self) -> bool:
        """Never: no manifest of anybody can pause this device's network (no lock below a minimum since 0.59)."""
        return False

    def peer_outdated(self, ver) -> bool:
        return False

    def version(self):
        return {"app": self.app, "proto": self.proto}

    def label(self, k):
        own, _contacts = self.who()
        fol = self.followed()
        if fol.get(k):
            return fol[k]
        return "one of your devices" if k in own else short(k)

    def listing(self):
        """Every version this device knows that is newer than this app or the target, judged, for the app."""
        out = []
        for vid, x in list(self.versions.items()):
            b = x["b"]
            if b["latest_app"] <= self.app and vid != self.target:
                continue
            j = self.judge(vid) or {}
            out.append(dict(j, id=vid, name=b.get("name") or version_name(b["latest_app"]), latest=b["latest_app"],
                            publisher=b["publisher"], publisher_label=self.label(b["publisher"]),
                            followed=b["publisher"] in self.followed(), plain=j.get("state") in ("recommended", "check"),
                            target=vid == self.target, chosen=vid == self.chosen,
                            retired=b["publisher"] in self.retired,
                            skipped=vid in self.skip, install=vid in self.install_ok, commit=b.get("commit", ""),
                            beta=b.get("channel") == BETA, allowed=self.allowed(vid),
                            source=bool(b.get("source")), parent=b.get("parent", ""),
                            file=bool(b["files"].get(self.platform) or (self.platform == "android" and b["apk_url"])),
                            same_named=[self.label(k) for k in j.get("same_named", [])],
                            different_named=[self.label(k) for k in j.get("different_named", [])],
                            same_known_n=len(j.get("same_known", []))))
        out.sort(key=lambda v: (not v["target"], -v["latest"]))
        return out

    def newer_known(self):
        """The newest version newer than this app that this device knows, whoever signed it (followed or not, checked or
        not), or None. «Up to date» may only be said when this is None AND some version is known at all; a device that
        follows nobody has no target, but it still hears of newer versions (they sit under «Other versions»)."""
        best = None
        for vid, x in list(self.versions.items()):
            b = x["b"]
            if b["latest_app"] > self.app and self.allowed(vid) and (best is None or b["latest_app"] > best[1]["latest_app"]):
                best = (vid, b)
        if not best:
            return None
        vid, b = best
        return {"id": vid, "latest": b["latest_app"], "name": b.get("name") or version_name(b["latest_app"]),
                "publisher_label": self.label(b["publisher"]), "followed": b["publisher"] in self.followed()}

    def beta_newer(self):
        """With the beta switch off: the newest BETA version newer than this app that this device heard of (the app says
        «switch on Receive beta versions»), else None. With it on every version counts in newer_known already."""
        if self.beta:
            return None
        best = None
        for vid, x in list(self.versions.items()):
            b = x["b"]
            if b.get("channel") == BETA and b["latest_app"] > self.app and (best is None or b["latest_app"] > best["latest"]):
                best = {"id": vid, "latest": b["latest_app"], "name": b.get("name") or version_name(b["latest_app"]),
                        "followed": b["publisher"] in self.followed()}
        return best

    def state(self):
        b, j = self.body, (self.judge(self.target) if self.target else None)
        return {"app": self.app, "app_name": version_name(self.app), "proto": self.proto, "required": False,
                "available": bool(b and b["latest_app"] > self.app),
                "newer": self.newer_known(), "known_n": len(self.versions),   # newer: a version nobody you follow checked
                "up_to_date": bool(self.versions) and self.newer_known() is None,   # said only on evidence, never on silence
                "latest": b["latest_app"] if b else None, "min": None,
                "latest_name": (b.get("name") or version_name(b["latest_app"])) if b else None, "min_name": None,
                "platform": self.platform, "file": bool(self.artifact()),   # the version names a file for this device
                "downloaded": bool(self.apk_path and os.path.exists(self.apk_path)) or bool(self.loaded or self.ready),
                "staged": bool(self.ready), "error": self.error, "peer": self.peer,
                "serves": sorted(p for p in PLATFORMS if self.local_file(p)),
                "target": self.target, "trust": (j or {}).get("state"), "publisher": b["publisher"] if b else None,
                "publisher_label": self.label(b["publisher"]) if b else None,
                "same_named": [self.label(k) for k in (j or {}).get("same_named", [])],
                "same_known_n": len((j or {}).get("same_known", [])),
                "may_install": self.may_install(), "auto": self.auto, "gift": self.gift,
                "plain": self.plain(self.target),   # a plain «Install»: trusted publisher, nobody known found a different file
                "github": {"on": self.github_on, "repo": self.github_repo, "checked": self.github_last.get("t"),
                           "release": self.github_last.get("tag"), "prerelease": self.github_last.get("prerelease"),
                           "error": self.github_last.get("error")},
                "beta": self.beta,   # «Receive beta versions» (task de75)
                "beta_newer": self.beta_newer(),   # switch off: a newer beta version exists (never the target here)
                "follow": [{"id": k, "label": self.label(k)} for k in self.followed()],
                "muted": sorted(self.muted),
                "retired": self.retired_list(),   # followed keys that retired, with their suggested successor (a tap)
                "follow_source": self.follow_source,   # "start" = the build's list, not yet confirmed or changed by the user
                "start": [{"id": k, "label": v or short(k)} for k, v in self.start.items()],
                "suggested": self.suggested(),
                "versions": self.listing()}

    def _check_url(self, url):
        if urllib.parse.urlparse(url).scheme not in ("http", "https"):
            raise ValueError("only http(s) update addresses")

    def fetch(self, base_url, timeout=15):
        """Fetches <base_url>/byte-update.json; True = a newer valid version."""
        self._check_url(base_url)
        with urllib.request.urlopen(base_url.rstrip("/") + "/byte-update.json", timeout=timeout, context=_ssl()) as r:
            m = json.loads(r.read(8192))
        return self.offer(m)

    def fetch_github(self, timeout=20):
        """Asks the release of `github_repo` (public API, no token) for its asset byte-update.json and offers it like
        a manifest from a neighbour (signature checked in open_manifest, strangers stay «other»). Returns the base address of
        the release's assets (for download(): the manifest's `url` fields are file names there), or None.
        Beta off: `/releases/latest` = GitHub's newest full release (never a pre-release or draft; none yet = an error that
        says so). Beta on: the release list, the newest release that is not a draft, pre-releases included."""
        repo = str(self.github_repo or "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ValueError("github: repository must be owner/name")
        hdr = {"User-Agent": f"BYTE-node/{APP_VERSION_NAME}", "Accept": "application/vnd.github+json"}
        self.github_last = {"t": int(time.time())}
        try:
            base = f"{self.github_api.rstrip('/')}/repos/{repo}/releases"
            if self.beta:
                req = urllib.request.Request(base + "?per_page=10", headers=hdr)
                with urllib.request.urlopen(req, timeout=timeout, context=_ssl()) as r:
                    rels = json.loads(r.read(GITHUB_MAX_JSON))
                rels = [x for x in (rels if isinstance(rels, list) else []) if isinstance(x, dict) and not x.get("draft")]
                if not rels:
                    raise ValueError("no release yet (beta versions count too)")
            else:
                try:
                    req = urllib.request.Request(base + "/latest", headers=hdr)
                    with urllib.request.urlopen(req, timeout=timeout, context=_ssl()) as r:
                        rels = [json.loads(r.read(GITHUB_MAX_JSON))]
                except urllib.error.HTTPError as e:
                    if e.code == 404:
                        raise ValueError("no stable release yet (switch on «Receive beta versions» for beta versions)") from None
                    raise
            rel, url = rels[0], None
            for x in rels:   # the newest release that carries the manifest
                assets = {a.get("name"): a.get("browser_download_url") for a in x.get("assets", []) if isinstance(a, dict)}
                if assets.get(GITHUB_MANIFEST):
                    rel, url = x, assets[GITHUB_MANIFEST]
                    break
            if not url:
                raise ValueError(f"release {rel.get('tag_name') or '?'} has no {GITHUB_MANIFEST}")
            self.github_last["prerelease"] = bool(rel.get("prerelease"))
            self._check_url(url)
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=timeout, context=_ssl()) as r:
                m = json.loads(r.read(GITHUB_MAX_JSON))
            if open_manifest(m, self.pub) is None:
                raise ValueError("release manifest: bad signature or form")
            self.offer(m)
            self.github_last["tag"] = str(rel.get("tag_name") or "")
            return url.rsplit("/", 1)[0] + "/"
        except Exception as e:   # noqa: BLE001  the state names it; the network way is untouched
            self.github_last["error"] = str(e)
            raise

    def _final_name(self, b, kind):
        return f"byte-{self.platform}-{b['latest_app']}.{'apk' if kind == 'apk' else 'zip'}"

    def artifact(self):
        """(url, sha256, size, kind) of the file this device installs from the target version, or None."""
        b = self.body
        if not b or b["latest_app"] <= self.app:
            return None
        f = b["files"].get(self.platform)
        if f:
            return f["url"], f["sha256"], f["size"], "apk" if self.platform == "android" else "zip"
        if self.platform == "android" and b["apk_url"]:
            return b["apk_url"], b["apk_sha256"], b["apk_size"], "apk"
        return None

    def resume(self, dest_dir):
        """After a restart: a file of the target that was already loaded and checked counts again (same name, size and
        SHA-256), so a phone does not load the APK once more every time the app restarts the node. Returns the path or None."""
        art = self.artifact()
        if not art:
            return None
        url, sha, size, kind = art
        final = os.path.join(dest_dir, self._final_name(self.body, kind))
        try:
            if os.path.isfile(final) and os.path.getsize(final) == size and self._sha(final) == sha:
                return self._done(final, kind, dest_dir, self.body)
        except OSError:
            pass
        return None

    def download(self, base_url, dest_dir, timeout=60):
        """Loads the target's file, checks size and SHA-256, only then it gets its final name.
        Android: the APK (handed to the package installer on the user's tap). Desktop: the zip bundle, unpacked into
        <dest>/staged/<N>/ and announced in <dest>/ready.json for the app shell once the user decided (may_install)."""
        art = self.artifact()
        if not art:
            return None
        url, sha, size, kind = art
        b = self.body
        url = urllib.parse.urljoin(base_url.rstrip("/") + "/", url)
        self._check_url(url)
        os.makedirs(dest_dir, exist_ok=True)
        final = os.path.join(dest_dir, self._final_name(b, kind))
        if os.path.exists(final) and self._sha(final) == sha:
            return self._done(final, kind, dest_dir, b)
        tmp = final + ".part"
        h, n = hashlib.sha256(), 0
        cap = min(size, APK_MAX if kind == "apk" else BUNDLE_MAX)
        try:
            with urllib.request.urlopen(url, timeout=timeout, context=_ssl()) as r, open(tmp, "wb") as f:
                while True:
                    c = r.read(65536)
                    if not c:
                        break
                    n += len(c)
                    if n > cap:
                        raise ValueError("file larger than the signed size")
                    h.update(c)
                    f.write(c)
            if n != size or h.hexdigest() != sha:
                raise ValueError("file does not match the signed manifest")
            os.replace(tmp, final)
        except Exception as e:   # noqa: BLE001
            self.error = str(e)
            if os.path.exists(tmp):
                os.remove(tmp)
            return None
        return self._done(final, kind, dest_dir, b)

    def load_release(self, folder):
        """A publisher's device: takes <folder>/byte-update.json (signed by any key) and serves its files to neighbours over
        BYTE links. Publishing it is that user's own decision, so this device follows that publisher and may install it."""
        self.release_dir = folder
        with open(os.path.join(folder, "byte-update.json"), encoding="utf-8") as f:
            m = json.load(f)
        b = open_manifest(m, self.pub)
        if b and b["publisher"] not in self.follow:
            self.set_follow(b["publisher"], True)
        news = self.offer(m)
        if b and b["id"] in self.versions and b["id"] not in self.install_ok:
            self.install_ok.add(b["id"])
            self.save()
        return news

    def find(self, serial, vid=None):
        """The version a neighbour asks pieces of: by id, or (nodes up to 0.58 send only the serial) the version of the
        publisher of manifests without a "pub" field with that serial, else the target with that serial."""
        if vid:
            return self.versions.get(vid, {}).get("b")
        for x in list(self.versions.values()):
            if x["b"]["serial"] == serial and x["b"]["publisher"] == self.pub:
                return x["b"]
        return self.body if self.body and self.body["serial"] == serial else None

    def entry(self, platform, vid=None):
        """(url, sha256, size) of a platform's file in a version (default the target), or None."""
        b = self.versions.get(vid, {}).get("b") if vid else self.body
        if not b:
            return None
        f = b["files"].get(platform)
        if f:
            return f["url"], f["sha256"], f["size"]
        if platform == "android" and b["apk_url"]:
            return b["apk_url"], b["apk_sha256"], b["apk_size"]
        return None

    def local_file(self, platform, vid=None):
        """Path of a file this node holds that matches a version (default the target) for that platform (checked once),
        else None. Sources: the publisher's folder (update_dir) and this node's own checked download."""
        vid = vid or self.target
        e, b = self.entry(platform, vid), self.versions.get(vid, {}).get("b")
        if not e or not b or platform not in PLATFORMS:
            return None
        key = (vid, platform)
        if key in self._served:
            return self._served[key]
        url, sha, size = e
        cands = []
        if self.release_dir:
            cands.append(os.path.join(self.release_dir, os.path.basename(urllib.parse.urlparse(url).path)))
        if self.data_dir:
            ext = "apk" if platform == "android" else "zip"
            cands.append(os.path.join(self.data_dir, "update", f"byte-{platform}-{b['latest_app']}.{ext}"))
        if platform == "android" and self.platform == "android":
            cands.append(installed_apk())   # an updated phone serves the APK it runs (same file as signed: SHA-256 below)
        for c in cands:
            if c and os.path.isfile(c) and os.path.getsize(c) == size and self._sha_cached(c) == sha:
                self._served[key] = c
                return c
        return None

    def read_part(self, serial, platform, off, vid=None):
        """One piece of a served file: (bytes, total size) or None (unknown version, not held, bad offset)."""
        b = self.find(serial, vid)
        if not b or type(off) is not int or off < 0:
            return None
        p = self.local_file(platform, b["id"])
        if not p:
            return None
        size = os.path.getsize(p)
        if off > size:
            return None
        with open(p, "rb") as f:
            f.seek(off)
            return f.read(PART), size

    def take_local(self, dest_dir):
        """A publisher's device that is itself behind: its own folder already holds the checked file for this device, so it
        is taken at once, no neighbour needed. Returns the final path or None."""
        if not self.wanted():
            return None
        p = self.local_file(self.platform)
        if not p:
            return None
        os.makedirs(dest_dir, exist_ok=True)
        tmp = os.path.join(dest_dir, os.path.basename(p) + ".local.part")
        shutil.copyfile(p, tmp)
        return self.accept(tmp, dest_dir)

    def wanted(self):
        """True while this device needs the target's file and has not got it checked yet."""
        return (bool(self.artifact()) and not (self.apk_path and os.path.exists(self.apk_path)) and not self.ready
                and not (self.loaded and os.path.exists(self.loaded)))

    def accept(self, tmp, dest_dir):
        """A file loaded over a BYTE link: same checks as a download (size, SHA-256 of the target), else deleted."""
        art = self.artifact()
        try:
            if not art:
                raise ValueError("no update for this device in the signed manifest")
            url, sha, size, kind = art
            if os.path.getsize(tmp) != size or self._sha(tmp) != sha:
                raise ValueError("file does not match the signed manifest")
            b = self.body
            final = os.path.join(dest_dir, self._final_name(b, kind))
            os.replace(tmp, final)
        except Exception as e:   # noqa: BLE001
            self.error = str(e)
            if os.path.exists(tmp):
                os.remove(tmp)
            return None
        return self._done(final, kind, dest_dir, b)

    def keep_for_others(self, tmp, platform, vid=None):
        """A file this node loaded only to hand it on (a neighbour asked for it): same checks as an own download against the
        version, then it lies where local_file() finds it. Older files of that platform go. Path or None."""
        vid = vid or self.target
        e, b = self.entry(platform, vid), self.versions.get(vid, {}).get("b")
        try:
            if not e or not b or platform not in PLATFORMS:
                raise ValueError("no file for this platform in the signed manifest")
            _url, sha, size = e
            if os.path.getsize(tmp) != size or self._sha(tmp) != sha:
                raise ValueError("file does not match the signed manifest")
            ext = "apk" if platform == "android" else "zip"
            latest = b["latest_app"]
            dest = os.path.dirname(tmp)
            final = os.path.join(dest, f"byte-{platform}-{latest}.{ext}")
            os.replace(tmp, final)
            for n in os.listdir(dest):   # older files of this platform: never served again
                v = n[len(f"byte-{platform}-"):-len(ext) - 1] if n.startswith(f"byte-{platform}-") and n.endswith("." + ext) else ""
                if v.isdigit() and int(v) < latest:
                    os.remove(os.path.join(dest, n))
        except (OSError, ValueError):
            if os.path.exists(tmp):
                os.remove(tmp)
            return None
        return final

    def _sha_cached(self, path):
        """SHA-256 of a candidate file, computed once per (path, size, mtime): a phone asked for every piece must not hash
        its 22 MB APK again each time (also when it does not match)."""
        st = os.stat(path)
        key = (path, st.st_size, st.st_mtime)
        c = self.__dict__.setdefault("_sha_memo", {})
        if key not in c:
            c[key] = self._sha(path)
        return c[key]

    @staticmethod
    def _sha(path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for c in iter(lambda: f.read(65536), b""):
                h.update(c)
        return h.hexdigest()

    def _done(self, final, kind, dest_dir, b):
        if kind == "apk":
            self.error, self.apk_path = None, final
            return final
        if not self.may_install(b["id"]):   # loaded and checked; it waits for the user's «Install» (or its own switch)
            self.error, self.loaded = None, final
            return final
        try:
            stage = stage_bundle(final, os.path.join(dest_dir, "staged", str(b["latest_app"])))
            with open(os.path.join(dest_dir, "ready.json.tmp"), "w", encoding="utf-8") as f:
                json.dump({"version": b["latest_app"], "serial": b["serial"], "platform": self.platform, "dir": stage,
                           "id": b["id"]}, f)
            os.replace(os.path.join(dest_dir, "ready.json.tmp"), os.path.join(dest_dir, "ready.json"))
        except Exception as e:   # noqa: BLE001
            self.error = str(e)
            return None
        self.error, self.ready, self.loaded = None, {"version": b["latest_app"], "dir": stage}, final
        return final


def stage_bundle(zip_path, dest):
    """Unpacks a checked bundle into an empty folder. Only plain relative files; anything that would leave the folder
    (absolute path, .., drive letter, link) rejects the whole bundle."""
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    root = os.path.realpath(dest)
    with zipfile.ZipFile(zip_path) as z:
        total = 0
        for i in z.infolist():
            name = i.filename.replace("\\", "/")
            if i.is_dir():
                continue
            target = os.path.realpath(os.path.join(dest, name))
            if name.startswith("/") or ":" in name or ".." in name.split("/") or not target.startswith(root + os.sep) or (i.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("bundle contains an unsafe path: " + name)
            total += i.file_size
            if total > 3 * BUNDLE_MAX:
                raise ValueError("bundle unpacks too large")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(i) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
    return dest