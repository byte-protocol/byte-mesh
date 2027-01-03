"""Hosted programs: server-side code that runs on a BYTE node and answers events (docs/PROGRAMS.md).

Like hosting a web site, but the thing that is hosted RUNS: it answers requests from the BYTE network (forms, APIs,
dynamic pages), wakes up on a timer, reaches the internet where its owner allows it, and may send BYTE within the limits
its owner granted. Every program runs in the WebAssembly sandbox (mesh/programs/sandbox.py) with the rights and quotas of
mesh/programs/rights.py; nothing it does leaves the sandbox except through `byte.call`, and every call is checked here.

Package (a ZIP): program.json (manifest), the wasm module, optional `www/` with static files served as they are.
Where it lives: <data_dir>/programs/<pid>/ with package/, state.json (grants, config, counters), store.json, log.txt.
pid = sha256 of the ZIP (hex); a name yourname.byte points to it (names entry kind «app»).

Who runs it: the owner's own node (default, free, full control). Running other people's programs for BYTE
(`programs.host_for_others`) is OFF from the factory and not built yet beyond the switch (docs/PROGRAMS.md).
"""
import base64
import collections
import hashlib
import io
import json
import mimetypes
import os
import queue
import re
import shutil
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from . import rights, sandbox
from .. import internet_exit, units

ABI = 1
ZIP_MAX = 8 * 1048576
ZIP_FILES = 200
WWW_FILE_MAX = 4 * 1048576
LOG_KEEP = 300
LOG_FILE_MAX = 512 * 1024
LOG_BURST = 200             # program log lines kept per event; a flood is cut with one note
STORE_KEY_MAX = 200
NET_TIMEOUT = 12
NET_RESPONSE_MAX = 2 * 1048576
TRAPS_TO_CRASH = 5          # that many traps within TRAP_WINDOW seconds -> the program is stopped as «crashed»
TRAP_WINDOW = 600
HTTP_WAIT = 30              # seconds a request waits for the program's answer
WASM_NAME_RE = re.compile(r"^[a-z0-9_][a-z0-9_./-]{0,120}$")   # the module path inside the package (security audit 6373)
NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$")
PRIVATE_NETS = ("10.", "127.", "169.254.", "192.168.", "0.", "100.64.", "100.65.", "100.66.", "100.67.", "100.68.", "100.69.",
                "100.7", "100.8", "100.9", "100.1")


class ProgramError(Exception):
    """Something the owner/caller did wrong; the text is shown to the person."""


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _jsize(obj):
    return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode())


def read_manifest(zbytes):
    """Validate a package ZIP; returns (manifest dict, wasm bytes, {www path: bytes})."""
    if len(zbytes) > ZIP_MAX:
        raise ProgramError(f"A program package can be at most {ZIP_MAX // 1048576} MB")
    try:
        z = zipfile.ZipFile(io.BytesIO(zbytes))
        names = [i for i in z.infolist() if not i.is_dir()]
    except zipfile.BadZipFile as e:
        raise ProgramError("This is not a ZIP file") from e
    if len(names) > ZIP_FILES:
        raise ProgramError(f"A program package can have at most {ZIP_FILES} files")
    files = {}
    for i in names:
        n = i.filename.replace("\\", "/").lstrip("/")
        if any(p in ("..", "") for p in n.split("/")) or "__MACOSX" in n or ":" in n or os.path.isabs(n):
            continue   # (security audit 6373: a drive letter survived the filter and os.path.join left the package folder)
        if i.file_size > WWW_FILE_MAX:
            raise ProgramError(f"{n} is larger than {WWW_FILE_MAX // 1048576} MB")
        files[n] = z.read(i)
    # one folder around everything (my-program/program.json): the folder is the package
    top = {n.split("/")[0] for n in files if "/" in n}
    if "program.json" not in files and len(top) == 1 and all("/" in n for n in files):
        t = top.pop() + "/"
        files = {n[len(t):]: b for n, b in files.items()}
    if "program.json" not in files:
        raise ProgramError("The package has no program.json")
    try:
        m = json.loads(files["program.json"].decode("utf-8"))
    except ValueError as e:
        raise ProgramError("program.json is not valid JSON: " + str(e)[:80]) from e
    if not isinstance(m, dict) or int(m.get("abi", 0)) != ABI:
        raise ProgramError(f"program.json must say \"abi\": {ABI}")
    name = str(m.get("name", "")).strip().lower()
    if not NAME_RE.match(name):
        raise ProgramError("program.json needs a name: letters a-z, digits and hyphens (2-32)")
    wasm_name = str(m.get("wasm") or "main.wasm").lstrip("/")
    if wasm_name not in files or not WASM_NAME_RE.match(wasm_name):
        raise ProgramError(f"The module {wasm_name} named in program.json is not in the package")
    www = {n[4:]: b for n, b in files.items() if n.startswith("www/") and n[4:]}
    man = {
        "abi": ABI, "name": name, "title": str(m.get("title") or name)[:80], "version": str(m.get("version") or "0.1")[:20],
        "description": str(m.get("description") or "")[:400], "wasm": wasm_name,
        "wants": m.get("wants") if isinstance(m.get("wants"), dict) else {},
        "config": m.get("config") if isinstance(m.get("config"), dict) else {},
        "config_schema": [x for x in (m.get("config_schema") or []) if isinstance(x, dict) and x.get("key")][:40],
        "tick_seconds": int(m.get("tick_seconds") or 0),
        "www": sorted(www)[:ZIP_FILES],
    }
    if _jsize(man["config"]) > 64 * 1024:
        raise ProgramError("program.json: config is too large (64 kB)")
    return man, files[wasm_name], www


class Program:
    """One installed program: its files, grants, config, store, log and (when running) its sandbox instance."""

    def __init__(self, mgr, folder):
        self.mgr = mgr
        self.folder = folder
        self.pid = os.path.basename(folder)
        with open(os.path.join(folder, "state.json"), encoding="utf-8") as f:
            self.state = json.load(f)
        self.manifest = self.state["manifest"]
        self.grants = rights.clean(self.state.get("grants"))
        self.config = self.state.get("config") or dict(self.manifest.get("config") or {})
        self.allow = rights.Allowance(self.state.setdefault("allowance", {}))
        self.counters = self.state.setdefault("counters", {})
        for k in ("events", "fuel", "traps", "http", "bytes_out", "paid", "net_bytes", "ticks", "denied"):
            self.counters.setdefault(k, 0)
        self.store = self._load_json("store.json", {})
        self.log_lines = collections.deque(maxlen=LOG_KEEP)
        self._log_lock = threading.Lock()
        self._log_pending = []
        self._log_burst = 0
        self._load_log()
        self.lock = threading.RLock()
        self.q = queue.Queue(maxsize=64)
        self.inst = None
        self.thread = None
        self.running = False
        self.trap_times = []
        self.event_times = collections.deque(maxlen=rights.CEILING["cpu"]["events_per_minute"])
        self.last_tick = 0
        self.status_text = self.state.get("status_text", "")
        self.module = None

    # ---- files
    def _load_json(self, name, default):
        try:
            with open(os.path.join(self.folder, name), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def _save_json(self, name, obj):
        p = os.path.join(self.folder, name)
        try:
            with open(p + ".tmp", "w", encoding="utf-8") as f:
                json.dump(obj, f, ensure_ascii=False)
            os.replace(p + ".tmp", p)
        except OSError:
            pass

    def save(self):
        with self.lock:
            self.state.update(grants=self.grants, config=self.config, status_text=self.status_text)
            self._save_json("state.json", self.state)

    def save_store(self):
        self._save_json("store.json", self.store)

    def _load_log(self):
        try:
            with open(os.path.join(self.folder, "log.txt"), encoding="utf-8", errors="replace") as f:
                for line in f.readlines()[-LOG_KEEP:]:
                    self.log_lines.append(line.rstrip("\n"))
        except OSError:
            pass

    def log(self, text, kind="program"):
        """A log line: kept in memory (LOG_KEEP) and written to log.txt in batches (flush_log). A program that floods
        the log keeps at most LOG_BURST lines per event; the rest is dropped with one note."""
        line = f"{_now()} [{kind}] {text}"
        with self._log_lock:
            if kind == "program":
                self._log_burst += 1
                if self._log_burst > LOG_BURST:
                    if self._log_burst == LOG_BURST + 1:
                        line = f"{_now()} [host] log throttled: more than {LOG_BURST} lines in one event are dropped"
                    else:
                        return
            self.log_lines.append(line)
            self._log_pending.append(line)
            many = len(self._log_pending) >= 200
        if many:
            self.flush_log()

    def flush_log(self):
        with self._log_lock:
            pending, self._log_pending = self._log_pending, []
            self._log_burst = 0
        if not pending:
            return
        p = os.path.join(self.folder, "log.txt")
        try:
            if os.path.exists(p) and os.path.getsize(p) > LOG_FILE_MAX:
                with open(p, encoding="utf-8", errors="replace") as f:
                    tail = f.read()[-LOG_FILE_MAX // 2:]
                with open(p, "w", encoding="utf-8") as f:
                    f.write(tail)
            with open(p, "a", encoding="utf-8") as f:
                f.write("\n".join(pending) + "\n")
        except OSError:
            pass

    def wasm_bytes(self):
        with open(os.path.join(self.folder, "package", self.manifest["wasm"]), "rb") as f:
            return f.read()

    def www_file(self, path):
        """Bytes and mime of a static file of the package, or None."""
        p = (path or "").lstrip("/") or "index.html"
        if p.endswith("/"):
            p += "index.html"
        if any(x in ("..", "") for x in p.split("/")):
            return None
        if p not in self.manifest.get("www", []):
            return None
        fp = os.path.join(self.folder, "package", "www", *p.split("/"))
        try:
            with open(fp, "rb") as f:
                return f.read(), mimetypes.guess_type(p)[0] or "application/octet-stream"
        except OSError:
            return None

    # ---- running
    def summary(self):
        with self.lock:
            inst = self.inst
            return {
                "pid": self.pid, "name": self.manifest["name"], "title": self.manifest["title"], "version": self.manifest["version"],
                "description": self.manifest["description"], "status": self.state.get("status", "stopped"),
                "status_text": self.status_text, "last_error": self.state.get("last_error", ""),
                "installed": self.state.get("installed"), "started": self.state.get("started"),
                "grants": self.grants, "grant_lines": rights.sentences(self.grants), "wants": self.manifest.get("wants", {}),
                "config": self.config, "config_schema": self.manifest.get("config_schema", []),
                "counters": dict(self.counters), "today": self.allow.today(),
                "memory_pages": inst.memory_pages() if inst else 0, "store_bytes": _jsize(self.store),
                "www": len(self.manifest.get("www", [])), "queue": self.q.qsize(),
                "engine": sandbox.engine_name(),
            }

    def start(self):
        with self.lock:
            if self.running:
                return
            if not sandbox.available():
                raise ProgramError("This device has no program engine (wasmtime): programs run on Windows/Linux computers")
            if self.module is None:
                self.module = sandbox.check_module(self.wasm_bytes())
            c = self.grants["cpu"]
            self.inst = sandbox.Instance(self.module, self._host, lambda t: self.log(t), c["fuel_per_event"], c["ms_per_event"], c["memory_mb"])
            self.running = True
            self.trap_times = []
            self.state.update(status="running", started=time.time(), last_error="")
            self.save()
            self.thread = threading.Thread(target=self._worker, name=f"byte-program-{self.manifest['name']}", daemon=True)
            self.thread.start()
            self.log(f"started ({self.manifest['title']} {self.manifest['version']}, {sandbox.engine_name()})", "host")
            self._enqueue({"kind": "start"}, None)

    def stop(self, status="stopped", why=""):
        with self.lock:
            was = self.running
            self.running = False
            self.state["status"] = status
            if why:
                self.state["last_error"] = why
            self.save()
        if was:
            try:
                self.q.put_nowait((None, None))   # wake the worker so it ends
            except queue.Full:
                pass
            self.log(f"{status}{': ' + why if why else ''}", "host")
        self.flush_log()
        self.inst = None

    def _enqueue(self, event, fut):
        try:
            self.q.put_nowait((event, fut))
            return True
        except queue.Full:
            return False

    def _worker(self):
        while self.running:
            try:
                event, fut = self.q.get(timeout=1)
            except queue.Empty:
                continue
            if event is None:
                break
            res, err = None, None
            try:
                res = self._run(event)
            except sandbox.Trap as e:
                err = e
            except Exception as e:   # noqa: BLE001
                err = sandbox.Trap("host", str(e)[:200])
            if fut is not None:
                fut.set((res, err))
            self.flush_log()

    def _run(self, event):
        """One event inside the sandbox; traps are counted and may stop the program."""
        inst = self.inst
        if inst is None or not self.running:
            raise sandbox.Trap("stopped", "the program is not running")
        try:
            res = inst.handle(event)
        except sandbox.Trap as e:
            with self.lock:
                self.counters["traps"] += 1
                self.counters["events"] += 1
                now = time.time()
                self.trap_times = [t for t in self.trap_times if now - t < TRAP_WINDOW] + [now]
                crash = len(self.trap_times) >= TRAPS_TO_CRASH
            self.log(f"event {event.get('kind')} stopped: {e} ({e.reason})", "trap")
            self.mgr.node_event("program", f"Program {self.manifest['name']}: {e}")
            if crash:
                self.stop("crashed", f"stopped after {TRAPS_TO_CRASH} errors in {TRAP_WINDOW // 60} minutes: {e}")
            raise
        with self.lock:
            self.counters["events"] += 1
            self.counters["fuel"] = inst.fuel_used
            if event.get("kind") == "tick":
                self.counters["ticks"] += 1
        if self.counters["events"] % 20 == 0:
            self.save()
        return res

    def _rate_ok(self):
        now = time.time()
        while self.event_times and now - self.event_times[0] > 60:
            self.event_times.popleft()
        if len(self.event_times) >= self.grants["cpu"]["events_per_minute"]:
            return False
        self.event_times.append(now)
        return True

    def ask(self, event, wait=HTTP_WAIT):
        """Run one event and wait for the answer (requests). Raises ProgramError for the caller."""
        if not self.running:
            raise ProgramError(f"{self.manifest['name']} is not running")
        if not self._rate_ok():
            raise ProgramError("too many requests for this program right now (its owner's limit per minute)")
        fut = _Future()
        if not self._enqueue(event, fut):
            raise ProgramError("the program is busy (its queue is full)")
        r = fut.get(wait)
        if r is None:
            raise ProgramError("the program did not answer in time")
        res, err = r
        if err is not None:
            raise ProgramError(f"the program failed: {err}")
        return res or {}

    def tick_due(self, now):
        t = self.grants["tick_seconds"]
        return self.running and t and now - self.last_tick >= t and self.q.qsize() < 2

    def tick(self):
        self.last_tick = time.time()
        if self._rate_ok():
            self._enqueue({"kind": "tick", "now": int(self.last_tick)}, None)

    # ---- the request of a visitor (own device, or another node through the BYTE channel)
    def serve(self, method, path, query="", headers=None, body=b"", frm="local"):
        """-> (status, headers dict, body bytes). Static www/ first (GET), then the program."""
        method = (method or "GET").upper()[:10]
        path = "/" + (path or "").lstrip("/")
        if method in ("GET", "HEAD"):
            st = self.www_file(path[1:])
            if st is not None:
                data, mime = st
                return 200, {"content-type": mime}, (b"" if method == "HEAD" else data)
            if path == "/" and self.www_file("index.html") and not self.grants["http"]["on"]:
                data, mime = self.www_file("index.html")
                return 200, {"content-type": mime}, data
        if not self.grants["http"]["on"]:
            if frm != "local":
                return 403, {"content-type": "text/plain"}, b"This program does not answer requests from the network"
        if len(body) > 1048576:
            return 413, {"content-type": "text/plain"}, b"request body too large (1 MB)"
        hd = {str(k).lower()[:60]: str(v)[:500] for k, v in (headers or {}).items() if k} if isinstance(headers, dict) else {}
        ev = {"kind": "http", "method": method, "path": path, "query": str(query or "")[:4000], "headers": dict(list(hd.items())[:30]),
              "from": frm}
        try:
            ev["body"] = body.decode("utf-8")
        except UnicodeDecodeError:
            ev["body_b64"] = base64.b64encode(body).decode()
        try:
            res = self.ask(ev)
        except ProgramError as e:
            code = 429 if "too many" in str(e) or "busy" in str(e) else 502
            return code, {"content-type": "text/plain"}, str(e).encode()
        status = int(res.get("status", 200)) if str(res.get("status", 200)).isdigit() else 200
        rh = {str(k).lower()[:60]: str(v)[:500] for k, v in (res.get("headers") or {}).items()} if isinstance(res.get("headers"), dict) else {}
        if "body_b64" in res:
            try:
                out = base64.b64decode(res["body_b64"])
            except (ValueError, TypeError):
                out = b""
        else:
            out = str(res.get("body", "")).encode("utf-8")
        if out and "content-type" not in rh:
            rh["content-type"] = "application/json" if isinstance(res.get("json"), (dict, list)) else "text/html; charset=utf-8"
        if isinstance(res.get("json"), (dict, list)) and not out:
            out = json.dumps(res["json"], ensure_ascii=False).encode()
            rh["content-type"] = "application/json"
        mx = self.grants["http"]["response_max"]
        if len(out) > mx:
            out = out[:mx]
            rh["x-byte-truncated"] = "1"
        with self.lock:
            self.counters["http"] += 1
            self.counters["bytes_out"] += len(out)
        return status, rh, out

    # ---- host calls from inside the sandbox (every one checked against the grants)
    def _host(self, op):
        o = str(op.get("op", ""))
        if o == "now":
            return {"now": time.time()}
        if o == "random":
            n = max(1, min(64, int(op.get("bytes", 16) or 16)))
            return {"hex": os.urandom(n).hex()}
        if o == "log":
            self.log(str(op.get("text", ""))[:1000])
            return {"ok": True}
        if o == "status":
            self.status_text = str(op.get("text", ""))[:160]
            return {"ok": True}
        if o == "config":
            return {"config": self.config}
        if o == "me":
            return {"node": self.mgr.node.signing_key.id, "name": self.manifest["name"], "pid": self.pid,
                    "account": self.mgr.account_id()}
        if o == "balance":
            return {"balance": self.mgr.balance()}
        if o.startswith("store_"):
            return self._store(o, op)
        if o == "pay":
            return self._pay(op)
        if o == "net":
            return self._net(op)
        with self.lock:
            self.counters["denied"] += 1
        return {"error": f"unknown host call «{o[:40]}»"}

    def _store(self, o, op):
        key = str(op.get("key", ""))[:STORE_KEY_MAX]
        with self.lock:
            if o == "store_get":
                return {"value": self.store.get(key)} if key in self.store else {"value": None}
            if o == "store_list":
                pre = str(op.get("prefix", ""))[:STORE_KEY_MAX]
                keys = sorted(k for k in self.store if k.startswith(pre))[:1000]
                return {"keys": keys}
            if o == "store_del":
                self.store.pop(key, None)
                self.save_store()
                return {"ok": True}
            if o == "store_set":
                if not key:
                    return {"error": "store_set needs a key"}
                old = self.store.get(key)
                self.store[key] = op.get("value")
                if _jsize(self.store) > self.grants["store"]["bytes"]:
                    if old is None:
                        self.store.pop(key, None)
                    else:
                        self.store[key] = old
                    with self.lock:
                        self.counters["denied"] += 1
                    return {"error": f"store is full ({self.grants['store']['bytes']} bytes allowed by the owner)"}
                self.save_store()
                return {"ok": True}
        return {"error": "unknown store call"}

    def _pay(self, op):
        try:
            amount = int(op.get("amount", 0))
        except (TypeError, ValueError):
            return {"error": "amount must be a whole number of units (1 BYTE = 100 units, at least 100)"}
        to = str(op.get("to", ""))[:80]
        memo = str(op.get("memo", ""))[:120]
        with self.lock:
            err = self.allow.pay(self.grants, amount)
            if err:
                self.counters["denied"] += 1
                self.log(f"payment of {amount} to {to[:16]} refused: {err}", "host")
                return {"error": err}
        try:
            r = self.mgr.pay(to, amount)
        except Exception as e:   # noqa: BLE001
            with self.lock:
                self.allow.unpay(amount)   # nothing left the balance: the quota is given back
            self.log(f"payment of {amount} to {to[:16]} failed: {str(e)[:120]}", "host")
            return {"error": str(e)[:200]}
        head = r.get("head") or {}
        if not head.get("accepted"):
            with self.lock:
                self.allow.unpay(amount)
            self.log(f"payment of {amount} to {to[:16]} not accepted: {head.get('text', '')[:100]}", "host")
            return {"error": "not accepted: " + str(head.get("text", ""))[:160]}
        with self.lock:
            self.counters["paid"] += amount
            self.save()
        self.log(f"paid {units.fmt(amount)} BYTE to {to[:20]}{' (' + memo + ')' if memo else ''}", "host")
        self.mgr.node_event("program", f"Program {self.manifest['name']} paid {units.fmt(amount)} BYTE to {to[:16]}{' (' + memo + ')' if memo else ''}")
        return {"ok": True, "paid": amount, "route": (r.get("stat") or {}).get("route")}

    def _net(self, op):
        url = str(op.get("url", ""))[:2000]
        try:
            u = urllib.parse.urlsplit(url)
        except ValueError:
            return {"error": "bad url"}
        host = (u.hostname or "").lower()
        if u.scheme not in ("https", "http") or not host:
            return {"error": "only http(s) addresses"}
        if not rights.host_allowed(self.grants, host):
            with self.lock:
                self.counters["denied"] += 1
            self.log(f"internet request to {host} refused: not in the owner's list", "host")
            return {"error": f"internet access to {host} is not allowed by the owner (allowed: {', '.join(self.grants['net']['hosts']) or 'nothing'})"}
        if not self.mgr.net_allowed():
            return {"error": "the owner of this device has switched internet access for programs off"}
        if host.startswith(PRIVATE_NETS) or host == "localhost" or host.endswith(".local") or host.endswith(".byte"):
            return {"error": "only public internet hosts"}
        method = str(op.get("method", "GET")).upper()[:10]
        body = str(op.get("body", "")).encode("utf-8") if op.get("body") is not None else None
        if body and len(body) > 256 * 1024:
            return {"error": "request body too large (256 kB)"}
        with self.lock:
            err = self.allow.net(self.grants, len(body or b"") + 512)
            if err:
                self.counters["denied"] += 1
                return {"error": err}
        hd = {"User-Agent": "BYTE-program/1", "Accept": "*/*"}
        for k, v in (op.get("headers") or {}).items() if isinstance(op.get("headers"), dict) else []:
            k = str(k)[:60]
            if k.lower() not in ("host", "content-length", "connection", "cookie"):
                hd[k] = str(v)[:500]
        if body is not None and "Content-Type" not in hd and "content-type" not in {k.lower() for k in hd}:
            hd["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, method=method, headers=hd)
        t0 = time.time()
        try:
            with _opener(self.grants).open(req, timeout=NET_TIMEOUT) as r:   # every resolved address checked, see _opener
                data = r.read(NET_RESPONSE_MAX + 1)
                status = r.status
                rh = {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            data = e.read(NET_RESPONSE_MAX + 1) if e.fp else b""
            status = e.code
            rh = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        except urllib.error.URLError as e:
            if isinstance(e.reason, internet_exit.BlockedAddress) or isinstance(e, _Refused):
                with self.lock:   # the name pointed inside (127.0.0.1, the router) or a redirect left the owner's list
                    self.counters["denied"] += 1
                self.log(f"internet request {method} {host} refused: {str(e.reason)[:100]}", "host")
                return {"error": "only public internet hosts: " + str(e.reason)[:160]}
            self.log(f"internet request {method} {host} failed: {str(e)[:100]}", "host")
            return {"error": "request failed: " + str(e)[:160]}
        except (socket.timeout, OSError, ValueError) as e:
            self.log(f"internet request {method} {host} failed: {str(e)[:100]}", "host")
            return {"error": "request failed: " + str(e)[:160]}
        truncated = len(data) > NET_RESPONSE_MAX
        data = data[:NET_RESPONSE_MAX]
        with self.lock:
            self.allow.net(self.grants, len(data))
            self.counters["net_bytes"] += len(data) + len(body or b"")
        res = {"status": status, "headers": {k: rh[k] for k in ("content-type", "date") if k in rh}, "ms": int((time.time() - t0) * 1000)}
        try:
            res["body"] = data.decode("utf-8")
        except UnicodeDecodeError:
            res["body_b64"] = base64.b64encode(data).decode()
        if truncated:
            res["truncated"] = True
        return res


class _Refused(urllib.error.URLError):
    """A redirect would leave the owner's host list (or http/https)."""


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Every redirect target is checked against the owner's host list like the first URL: a listed host must not be
    able to send the program's request (with its headers) to a host the owner never allowed (task 3812, with F4)."""
    max_redirections = internet_exit.MAX_REDIRECTS

    def __init__(self, grants):
        super().__init__()
        self.grants = grants

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlsplit(newurl)
        host = (u.hostname or "").lower()
        if (u.scheme not in ("http", "https") or not host or not rights.host_allowed(self.grants, host)
                or host.startswith(PRIVATE_NETS) or host == "localhost" or host.endswith(".local") or host.endswith(".byte")):
            raise _Refused(f"redirect to {host or newurl[:60]} is not in the owner's list")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener(grants):
    """The program's HTTP(S) client: the internet exit's handlers connect only to PUBLIC addresses - every address the
    host name resolves to is checked and the socket opens to the checked IP itself (security audit 6373 F4, task 3812:
    before, the host list was checked by NAME only and urlopen then went wherever the name resolved, 127.0.0.1 or the
    router, with the program's headers). No proxy from the environment, no file:/ftp:/data:, redirects re-checked."""
    o = urllib.request.OpenerDirector()
    for h in (internet_exit._PublicHTTPHandler(), internet_exit._PublicHTTPSHandler(), _Redirects(grants),
              urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
        o.add_handler(h)
    return o


class _Future:
    def __init__(self):
        self.ev = threading.Event()
        self.val = None

    def set(self, v):
        self.val = v
        self.ev.set()

    def get(self, timeout):
        return self.val if self.ev.wait(timeout) else None


class Programs:
    """All programs of this node (owner's view + the service for the network)."""

    def __init__(self, node):
        self.node = node
        self.folder = os.path.join(node.data_dir, "programs")
        os.makedirs(self.folder, exist_ok=True)
        self.items = {}
        self.lock = threading.RLock()
        self._load()
        self.running = False

    # ---- node glue
    def node_event(self, kind, text):
        try:
            self.node.event(kind, text)
        except Exception:   # noqa: BLE001
            pass

    def account_id(self):
        try:
            return self.node.account.id
        except AttributeError:
            return None

    def balance(self):
        try:
            return self.node.ledger.balance() if self.node.ledger else 0
        except Exception:   # noqa: BLE001
            return 0

    def pay(self, to, amount):
        """A program's payment: @name or device id, through the node's normal payment path (routes, relays, receipts)."""
        from .. import names as namesmod
        if to.startswith(namesmod.NICK):
            to = self.node.nick_device(to)
        elif to.endswith("." + namesmod.TLD):
            r = self.node.names_resolve(to)
            tg = next((t for t in (r.get("targets") or []) if t.get("kind") in ("node", "wallet")), None)
            if not tg or tg["kind"] != "node":
                raise ValueError(f"{to} does not point to a device")
            to = tg["value"]
        if not re.fullmatch(r"[0-9a-f]{64}", to):
            raise ValueError("recipient must be a device id, @name or name.byte")
        return self.node.pay(to, amount, gift=False)

    def cfg(self):
        c = self.node.cfg.setdefault("programs", {})
        c.setdefault("host_for_others", False)   # off from the factory: running strangers' programs for BYTE is not built
        c.setdefault("net", True)                 # the owner's master switch for programs' internet access
        return c

    def net_allowed(self):
        return bool(self.cfg().get("net", True))

    # ---- lifecycle
    def _load(self):
        for pid in sorted(os.listdir(self.folder)):
            d = os.path.join(self.folder, pid)
            if os.path.isfile(os.path.join(d, "state.json")):
                try:
                    self.items[pid] = Program(self, d)
                except (OSError, ValueError, KeyError) as e:
                    self.node_event("program", f"program {pid[:12]} could not be loaded: {e}")

    def start(self):
        """Called by the node: programs that were running when the node stopped run again; the tick scheduler starts."""
        self.running = True
        for p in list(self.items.values()):
            if p.state.get("status") == "running":
                try:
                    p.start()
                except (ProgramError, sandbox.SandboxError) as e:
                    p.stop("stopped", str(e))
        threading.Thread(target=self._scheduler, name="byte-programs-ticks", daemon=True).start()

    def stop_all(self):
        self.running = False
        for p in list(self.items.values()):
            if p.running:
                p.running = False
                p.state["status"] = "running"   # so it starts again with the node
                p.save()

    def _scheduler(self):
        while self.running and getattr(self.node, "running", True):
            now = time.time()
            for p in list(self.items.values()):
                try:
                    if p.tick_due(now):
                        p.tick()
                except Exception:   # noqa: BLE001
                    pass
            time.sleep(1)

    def install(self, zbytes, grants=None, config=None, start=True):
        """Install (or replace: same name) a package; returns the summary."""
        man, wasm, www = read_manifest(zbytes)
        if sandbox.available():
            sandbox.check_module(wasm)   # imports/exports checked before anything is written
        pid = hashlib.sha256(zbytes).hexdigest()
        with self.lock:
            old = [p for p in self.items.values() if p.manifest["name"] == man["name"]]
            for p in old:
                p.stop()
            d = os.path.join(self.folder, pid)
            if os.path.isdir(d):
                shutil.rmtree(d, ignore_errors=True)
            os.makedirs(os.path.join(d, "package", "www"), exist_ok=True)
            target = os.path.realpath(os.path.join(d, "package", man["wasm"]))
            if not target.startswith(os.path.realpath(os.path.join(d, "package")) + os.sep):
                raise ProgramError("The module path leaves the package")   # security audit 6373
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                f.write(wasm)
            with open(os.path.join(d, "package", "program.json"), "w", encoding="utf-8") as f:
                json.dump(man, f, ensure_ascii=False, indent=1)
            for n, b in www.items():
                fp = os.path.join(d, "package", "www", *n.split("/"))
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                with open(fp, "wb") as f:
                    f.write(b)
            g = rights.clean(grants) if grants is not None else rights.from_wants(man["wants"])
            if man["tick_seconds"] and grants is None:
                g["tick_seconds"] = rights.clean({"tick_seconds": man["tick_seconds"]})["tick_seconds"]
            cfg = dict(man["config"])
            if isinstance(config, dict):
                cfg.update(config)
            carried = {}
            for p in old:   # the same program again: its store and config carry over (like redeploying a web app)
                carried = {"store": p.store, "config": p.config if config is None else cfg, "allowance": p.state.get("allowance", {})}
                self.items.pop(p.pid, None)
                if p.pid != pid:
                    shutil.rmtree(p.folder, ignore_errors=True)
            state = {"pid": pid, "manifest": man, "grants": g, "config": carried.get("config", cfg), "status": "stopped",
                     "installed": time.time(), "counters": {}, "allowance": carried.get("allowance", {})}
            with open(os.path.join(d, "state.json"), "w", encoding="utf-8") as f:
                json.dump(state, f, ensure_ascii=False)
            if carried.get("store"):
                with open(os.path.join(d, "store.json"), "w", encoding="utf-8") as f:
                    json.dump(carried["store"], f, ensure_ascii=False)
            p = Program(self, d)
            self.items[pid] = p
        self.node_event("program", f"Program {man['name']} {man['version']} installed ({len(wasm) // 1024} kB, {len(www)} static files)")
        if start:
            p.start()
        return p.summary()

    def get(self, pid):
        p = self.items.get(str(pid or ""))
        if p is None:
            by_name = [x for x in self.items.values() if x.manifest["name"] == str(pid or "")]
            if len(by_name) == 1:
                return by_name[0]
            raise ProgramError("unknown program")
        return p

    def delete(self, pid):
        p = self.get(pid)
        p.stop()
        with self.lock:
            self.items.pop(p.pid, None)
        shutil.rmtree(p.folder, ignore_errors=True)
        self.node_event("program", f"Program {p.manifest['name']} removed")

    def ids16(self):
        return [p.pid[:16] for p in self.items.values() if p.running and p.grants["http"]["on"]]

    # ---- the service for the network: a request through the BYTE channel (node._destination kind "app")
    def serve(self, a, frm):
        pid = str(a.get("pid", ""))
        p = next((x for x in self.items.values() if x.pid == pid or x.pid.startswith(pid) and len(pid) >= 16), None)
        if p is None or not p.running:
            raise ValueError("This program is not running here")
        body = base64.b64decode(a.get("body_b64", "")) if a.get("body_b64") else str(a.get("body", "")).encode()
        status, hd, out = p.serve(a.get("method", "GET"), a.get("path", "/"), a.get("query", ""), a.get("headers"), body, frm or "network")
        return {"status": status, "headers": hd, "path": "/" + str(a.get("path", "")).lstrip("/"), "program": p.manifest["name"]}, out

    def hosts_of(self, pid):
        """Nodes in the topology that announce this program (host.apps, pid[:16])."""
        short = pid[:16]
        out = []
        for k, off in list(self.node.topo.items()):
            h = off.get("host")
            if isinstance(h, dict) and short in (h.get("apps") or []):
                out.append(k)
        return out

    def fetch(self, d):
        """The app's request: {pid|name, method, path, query, body, headers} -> {status, headers, body|body_b64, where}."""
        target = str(d.get("pid") or d.get("name") or "")
        pid = target
        if target.endswith(".byte") or (not re.fullmatch(r"[0-9a-f]{16,64}", target) and target):
            r = self.node.names_resolve(target if target.endswith(".byte") else target + ".byte")
            tg = next((t for t in (r.get("targets") or []) if t.get("kind") == "app"), None)
            if not tg:
                local = [x for x in self.items.values() if x.manifest["name"] == target]
                if not local:
                    raise ProgramError(f"{target} does not point to a program")
                pid = local[0].pid
            else:
                pid = tg["value"]
        method = str(d.get("method", "GET")).upper()[:10]
        path = "/" + str(d.get("path", "")).lstrip("/")
        body = base64.b64decode(d["body_b64"]) if d.get("body_b64") else str(d.get("body", "")).encode()
        mine = next((x for x in self.items.values() if x.pid == pid or (len(pid) >= 16 and x.pid.startswith(pid))), None)
        if mine is not None:
            if not mine.running:
                raise ProgramError(f"{mine.manifest['name']} is not running on this device")
            status, hd, out = mine.serve(method, path, d.get("query", ""), d.get("headers"), body, "local")
            res = {"status": status, "headers": hd, "where": {"own": True, "program": mine.manifest["name"]}}
        else:
            hosts = self.hosts_of(pid)
            if not hosts:
                raise ProgramError("Nobody in reach runs this program right now")
            req = {"kind": "app", "pid": pid, "method": method, "path": path, "query": str(d.get("query", ""))[:4000],
                   "headers": d.get("headers") if isinstance(d.get("headers"), dict) else {}}
            if body:
                try:
                    req["body"] = body.decode("utf-8")
                except UnicodeDecodeError:
                    req["body_b64"] = base64.b64encode(body).decode()
            # promised at most one program answer (rights.DEFAULTS http.response_max) plus headers: the sender's balance must cover it
            r = self.node.browse({"type": "app", "node": hosts[0], "pid": pid, "bytes": 4000,
                                  "max_response": rights.DEFAULTS["http"]["response_max"] + 65536}, path, "app", req=req)
            head = r["head"]
            out = r["raw"]
            res = {"status": int(head.get("status", 200)), "headers": head.get("headers") or {},
                   "where": {"own": False, "host": hosts[0], "route": (r.get("stat") or {}).get("route"), "cost": (r.get("stat") or {}).get("cost"),
                             "bytes": (r.get("stat") or {}).get("bytes"), "ms": (r.get("stat") or {}).get("duration_ms")}}
        try:
            res["body"] = out.decode("utf-8")
        except UnicodeDecodeError:
            res["body_b64"] = base64.b64encode(out).decode()
        return res

    # ---- the app's API (/api/programs...)
    def api(self, method, path, d):
        p = path[len("/api/programs"):].strip("/")
        if method == "GET":
            if p == "":
                return {"engine": {"available": sandbox.available(), "name": sandbox.engine_name()},
                        "host_for_others": bool(self.cfg().get("host_for_others")), "net": self.net_allowed(),
                        "mine": [x.summary() for x in self.items.values()], "defaults": rights.DEFAULTS, "ceiling": rights.CEILING,
                        "abi": ABI}
            m = re.fullmatch(r"([0-9a-f]{16,64}|[a-z0-9-]+)/log", p)
            if m:
                x = self.get(m.group(1))
                return {"pid": x.pid, "lines": list(x.log_lines)[-int(d.get("n", 200) or 200):]}
            m = re.fullmatch(r"([0-9a-f]{16,64}|[a-z0-9-]+)", p)
            if m:
                return self.get(m.group(1)).summary()
            raise ProgramError("unknown call")
        if p == "install":
            try:
                z = base64.b64decode(d.get("zip_b64", ""))
            except (ValueError, TypeError) as e:
                raise ProgramError("package is not base64") from e
            return self.install(z, d.get("grants"), d.get("config"), bool(d.get("start", True)))
        if p == "inspect":   # before installing: what is in the package and what it asks for
            try:
                z = base64.b64decode(d.get("zip_b64", ""))
            except (ValueError, TypeError) as e:
                raise ProgramError("package is not base64") from e
            man, wasm, www = read_manifest(z)
            if sandbox.available():
                sandbox.check_module(wasm)
            g = rights.from_wants(man["wants"])
            if man["tick_seconds"]:
                g["tick_seconds"] = rights.clean({"tick_seconds": man["tick_seconds"]})["tick_seconds"]
            return {"manifest": {k: v for k, v in man.items() if k != "www"}, "www": len(www), "wasm_bytes": len(wasm),
                    "grants": g, "grant_lines": rights.sentences(g), "pid": hashlib.sha256(z).hexdigest(),
                    "engine": {"available": sandbox.available(), "name": sandbox.engine_name()},
                    "replaces": next((x.pid for x in self.items.values() if x.manifest["name"] == man["name"]), None)}
        if p == "start":
            x = self.get(d.get("pid"))
            x.start()
            return x.summary()
        if p == "stop":
            x = self.get(d.get("pid"))
            x.stop()
            return x.summary()
        if p == "delete":
            self.delete(d.get("pid"))
            return {"ok": True}
        if p == "config":
            x = self.get(d.get("pid"))
            c = d.get("config")
            if not isinstance(c, dict) or _jsize(c) > 64 * 1024:
                raise ProgramError("config must be an object (64 kB)")
            with x.lock:
                x.config = c
                x.save()
            x.log("config changed by the owner", "host")
            if x.running:
                x._enqueue({"kind": "config"}, None)
            return x.summary()
        if p == "grants":
            x = self.get(d.get("pid"))
            with x.lock:
                x.grants = rights.clean(d.get("grants"))
                x.save()
            x.log("rights changed by the owner: " + "; ".join(rights.sentences(x.grants)), "host")
            if x.running:   # limits of the sandbox (fuel, memory) apply to the next start; the rest applies now
                x.stop()
                x.start()
            return x.summary()
        if p == "event":   # the owner injects a test event into an own program (the app's «Test» button)
            x = self.get(d.get("pid"))
            ev = d.get("event") if isinstance(d.get("event"), dict) else {}
            ev = dict(ev, kind=str(ev.get("kind") or "test")[:40], owner=True)   # the program's own fields stay (e.g. «from» = a chain address)
            return {"result": x.ask(ev)}
        if p == "fetch":
            return self.fetch(d)
        if p == "settings":
            c = self.cfg()
            if "net" in d:
                c["net"] = bool(d["net"])
            if "host_for_others" in d:
                c["host_for_others"] = False   # not built: the switch stays off (docs/PROGRAMS.md)
            return {"net": c["net"], "host_for_others": c["host_for_others"]}
        raise ProgramError("unknown call")
