"""The sandbox for hosted programs (docs/PROGRAMS.md): WebAssembly in wasmtime, nothing else.

A program is a WebAssembly module (any language that compiles to wasm32: Rust, C, AssemblyScript, Go ...) with a tiny
contract, the «BYTE program ABI 1»:
  exports   memory
            byte_alloc(len: i32) -> ptr: i32          the host puts bytes into the module's memory through this
            byte_handle(ptr: i32, len: i32) -> i64    one event in (JSON), one answer out (JSON); i64 = ptr << 32 | len
  imports   byte.call(ptr: i32, len: i32) -> i64      ONE host call (JSON in, JSON out): log, store, pay, net, now ...
                                                      every op is checked against the owner's grants (mesh/programs/rights.py)
            byte.log(ptr: i32, len: i32)              a log line
No WASI, no file system, no sockets, no clock, no randomness except what `byte.call` hands out. A module that imports
anything else does not even load. Each event runs with a fuel budget (instructions), a wall-clock deadline (epochs) and a
memory ceiling; a trap (out of fuel, out of memory, deadline, a bug) ends the event, the host decides what happens next.

Engine availability: wasmtime (pip `wasmtime`) on Windows, Linux x86_64 and aarch64, macOS. Where it is missing (the
Android app's Python, armv7) `available()` is False and the node says so instead of running anything.
"""
import json
import threading
import time

try:
    import wasmtime
except ImportError:   # the Android/armv7 Python: no engine, programs cannot run on this device
    wasmtime = None

PAGE = 65536
EPOCH_MS = 100          # one epoch tick: the time unit of the wall-clock deadline
ALLOWED_IMPORTS = {("byte", "call"), ("byte", "log")}
REQUIRED_EXPORTS = ("memory", "byte_alloc", "byte_handle")
CALL_MAX = 8 * 1048576  # largest blob a program may hand to the host in one call


def available():
    return wasmtime is not None


def engine_name():
    if wasmtime is None:
        return None
    try:
        from importlib.metadata import version
        return "wasmtime " + version("wasmtime")
    except Exception:   # noqa: BLE001
        return "wasmtime"


class SandboxError(Exception):
    """A module that cannot be accepted (bad imports, missing exports, invalid wasm)."""


class Trap(Exception):
    """The program was stopped during an event. `reason`: fuel | memory | deadline | trap | abi."""

    def __init__(self, reason, text):
        super().__init__(text)
        self.reason = reason


_ENGINE = None
_ENGINE_LOCK = threading.Lock()
_TICKER = None


def _engine():
    """One engine for all programs on this node; a ticker thread advances its epoch every EPOCH_MS."""
    global _ENGINE, _TICKER
    with _ENGINE_LOCK:
        if _ENGINE is None:
            cfg = wasmtime.Config()
            cfg.consume_fuel = True
            cfg.epoch_interruption = True
            cfg.wasm_threads = False
            cfg.wasm_memory64 = False
            _ENGINE = wasmtime.Engine(cfg)
            _TICKER = threading.Thread(target=_tick, name="byte-programs-epoch", daemon=True)
            _TICKER.start()
        return _ENGINE


def _tick():
    while True:
        time.sleep(EPOCH_MS / 1000)
        try:
            _ENGINE.increment_epoch()
        except Exception:   # noqa: BLE001
            return


def check_module(wasm_bytes):
    """Compile and inspect a module: only the two host imports, the three exports. Returns the compiled Module."""
    if wasmtime is None:
        raise SandboxError("This device has no program engine (wasmtime is missing)")
    try:
        mod = wasmtime.Module(_engine(), wasm_bytes)
    except Exception as e:   # noqa: BLE001
        raise SandboxError("Not a valid WebAssembly module: " + str(e).splitlines()[0][:200]) from e
    for imp in mod.imports:
        if (imp.module, imp.name) not in ALLOWED_IMPORTS:
            raise SandboxError(f"The program wants «{imp.module}.{imp.name}», which BYTE does not offer "
                               "(only byte.call and byte.log: no files, no sockets, no WASI)")
    names = {e.name for e in mod.exports}
    missing = [n for n in REQUIRED_EXPORTS if n not in names]
    if missing:
        raise SandboxError("The program lacks the exports " + ", ".join(missing) + " (BYTE program ABI 1)")
    return mod


class Instance:
    """One running program. `host(op: dict) -> dict` answers host calls; `log(text)` takes log lines.
    Limits: fuel per event, ms per event (CPU wall clock, host calls excluded), memory in MB."""

    def __init__(self, module, host, log, fuel, ms, memory_mb):
        self.module = module
        self.host = host
        self.log = log
        self.fuel = int(fuel)
        self.ms = int(ms)
        self.memory_bytes = int(memory_mb) * 1048576
        self.lock = threading.Lock()
        self.events = 0
        self.fuel_used = 0
        self.restarts = 0
        self._instantiate()

    def _instantiate(self):
        eng = _engine()
        self.store = wasmtime.Store(eng)
        self.store.set_limits(self.memory_bytes, -1, 1, 4, 1)   # memory bytes, table elements (any), instances, tables, memories
        self.store.set_fuel(self.fuel)
        self.store.set_epoch_deadline(max(1, self.ms // EPOCH_MS))
        linker = wasmtime.Linker(eng)
        i32, i64 = wasmtime.ValType.i32(), wasmtime.ValType.i64()
        linker.define_func("byte", "call", wasmtime.FuncType([i32, i32], [i64]), self._call, access_caller=True)
        linker.define_func("byte", "log", wasmtime.FuncType([i32, i32], []), self._log, access_caller=True)
        self.inst = linker.instantiate(self.store, self.module)
        ex = self.inst.exports(self.store)
        self.mem = ex["memory"]
        self.alloc = ex["byte_alloc"]
        self.handle_fn = ex["byte_handle"]

    # ---- host imports
    def _read(self, st, p, n):
        p, n = int(p) & 0xffffffff, int(n) & 0xffffffff
        if n > CALL_MAX or p + n > self.mem.data_len(st):
            raise wasmtime.Trap("program handed the host a pointer outside its memory")
        return bytes(self.mem.read(st, p, p + n))

    def _put(self, st, data):
        """Copy bytes into the module (through its byte_alloc) and return ptr << 32 | len."""
        p = int(self.alloc(st, len(data))) & 0xffffffff
        if p == 0 or p + len(data) > self.mem.data_len(st):
            raise wasmtime.Trap("program's byte_alloc returned no room")
        self.mem.write(st, data, p)
        return (p << 32) | len(data)

    def _log(self, caller, p, n):
        text = self._read(caller, p, n).decode("utf-8", "replace")
        self.log(text[:1000])

    def _call(self, caller, p, n):
        raw = self._read(caller, p, n)
        try:
            op = json.loads(raw.decode("utf-8", "replace"))
            if not isinstance(op, dict):
                raise ValueError("op must be an object")
        except ValueError as e:
            res = {"error": "bad host call: " + str(e)[:100]}
        else:
            # a host call (network!) may take long: the deadline pauses for it and starts again afterwards
            self.store.set_epoch_deadline(10 ** 9)
            try:
                res = self.host(op)
            except Exception as e:   # noqa: BLE001 - a host bug must not take the node down, the program sees an error
                res = {"error": "host: " + str(e)[:200]}
            finally:
                self.store.set_epoch_deadline(max(1, self.ms // EPOCH_MS))
        if not isinstance(res, dict):
            res = {"error": "host returned nothing"}
        return self._put(caller, json.dumps(res, ensure_ascii=False, separators=(",", ":")).encode())

    # ---- one event
    def handle(self, event):
        """event: dict -> dict answer of the program. Raises Trap (the instance is fresh again afterwards)."""
        with self.lock:
            data = json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode()
            self.store.set_fuel(self.fuel)
            self.store.set_epoch_deadline(max(1, self.ms // EPOCH_MS))
            t0 = time.time()
            try:
                pl = self._put(self.store, data)
                r = int(self.handle_fn(self.store, pl >> 32, pl & 0xffffffff))
                out = self._read(self.store, (r >> 32) & 0xffffffff, r & 0xffffffff)
            except wasmtime.Trap as e:
                self._count()
                self._after_trap()
                raise Trap(*self._reason(e, t0)) from None
            except wasmtime.WasmtimeError as e:   # e.g. the store is poisoned after a trap
                self._count()
                self._after_trap()
                raise Trap("trap", str(e).splitlines()[0][:200]) from None
            self._count()
            try:
                res = json.loads(out.decode("utf-8", "replace")) if out else {}
            except ValueError:
                raise Trap("abi", "the program answered with something that is not JSON") from None
            return res if isinstance(res, dict) else {}

    def _count(self):
        try:
            self.fuel_used += max(0, self.fuel - int(self.store.get_fuel()))
        except Exception:   # noqa: BLE001
            self.fuel_used += self.fuel
        self.events += 1

    def _after_trap(self):
        self.restarts += 1
        try:
            self._instantiate()   # a trapped instance is gone: fresh memory, the program's state lives in the store only
        except Exception:   # noqa: BLE001
            pass

    def _reason(self, e, t0):
        s = str(e)
        first = s.splitlines()[0][:200]
        low = s.lower()
        if "fuel" in low:
            return "fuel", "out of fuel: the program used up its CPU budget for one event"
        if "epoch" in low or "interrupt" in low or "deadline" in low:
            return "deadline", f"deadline: the program ran longer than {self.ms} ms"
        if "memory" in low and ("limit" in low or "grow" in low or "out of bounds" in low):
            return "memory", "memory: the program wanted more memory than its ceiling allows"
        if "unreachable" in low:
            return "trap", "the program hit `unreachable` (a panic or an assertion failed)"
        return "trap", first

    def memory_pages(self):
        try:
            return int(self.mem.size(self.store))
        except Exception:   # noqa: BLE001
            return 0
