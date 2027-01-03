"""Bluetooth LE bridge to BYTE phones started by the node itself (mesh/ble_chat.py), so the owner does not run anything by hand.

Runs while the Bluetooth way is allowed (Settings > Ways to connect) and `bleak` is installed; stops at once when Bluetooth is
switched off. Off with BYTE_BLE_AUTO=0. Never in test runs. On a device without bleak (Android, Termux, ESP32) it does nothing and says so in state().

bleak may also come WITH the mesh code: a folder `vendor/` next to `mesh/` (or BYTE_PYLIB=<folder>) is put on the import path
first, e.g. the unpacked wheels bleak + dbus_fast for a Linux laptop without pip (Laptop 11.12.: no bleak -> no bridge at all).
state() carries one honest line for the connect page: "Connected with …" / "Looking for BYTE devices over Bluetooth · none found yet" /
why Bluetooth LE does not run here.
"""
import asyncio
import os
import sys
import threading

VENDOR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor")


def _vendor_paths():
    """Folders with bundled Python packages (bleak, dbus_fast), first on the import path."""
    out = []
    for d in (os.environ.get("BYTE_PYLIB", ""), VENDOR):
        if d and os.path.isdir(d) and d not in sys.path:
            sys.path.insert(0, d)
            out.append(d)
    return out


class BleAuto:
    def __init__(self, name="PC", log=None, runner=None, lookup=None):
        self.name = name
        self.lookup = lookup            # mesh/ble_lookup.Lookup: phones without a node search through this node
        self.log = log or (lambda t: None)
        self.runner = runner            # tests: async callable(name, log) instead of ble_chat.run
        self.thread = None
        self.loop = None
        self.task = None
        self.note = ""
        self.wanted = False
        self.told = ""              # the reason last written to the log (each reason once)
        self.holder = {}            # ble_chat.run puts its Bridge here
        self.lock = threading.Lock()

    def available(self) -> bool:
        if os.environ.get("BYTE_BLE_AUTO", "1") == "0":
            self.note = "switched off (BYTE_BLE_AUTO=0)"
            return False
        if self.runner:
            return True
        if "pytest" in sys.modules or "unittest" in sys.modules:   # test nodes never reach for the real Bluetooth adapter
            self.note = "not in tests"
            return False
        try:
            _vendor_paths()
            import bleak  # noqa: F401
            return True
        except Exception:   # noqa: BLE001
            self.note = "no bleak on this device"
            return False

    def running(self) -> bool:
        return bool(self.thread and self.thread.is_alive())

    def sync(self, want: bool):
        """Start or stop the bridge so that it runs exactly while `want` (Bluetooth allowed)."""
        with self.lock:
            self.wanted = bool(want)
            if want and not self.running() and not self.available():
                if self.note != self.told and self.note != "not in tests":   # say once why phones cannot reach this device over Bluetooth
                    self.told = self.note
                    self.log(f"bluetooth LE: not available on this device ({self.note}), phones cannot connect over Bluetooth")
            if want and not self.running() and self.available():
                self.thread = threading.Thread(target=self._main, daemon=True, name="ble-bridge")
                self.thread.start()
            elif not want and self.running():
                loop, task = self.loop, self.task
                if loop and task:
                    loop.call_soon_threadsafe(task.cancel)
                self.thread.join(5)
                self.thread = None

    def _main(self):
        self.loop = asyncio.new_event_loop()
        try:
            if self.runner:
                coro = self.runner(self.name, self.log)
            else:
                from mesh import ble_chat
                coro = ble_chat.run(self.name, False, self.log, self.holder, self.lookup)
            self.task = self.loop.create_task(coro)
            self.note = "running"
            self.loop.run_until_complete(self.task)
        except asyncio.CancelledError:
            self.note = "stopped"
        except Exception as e:   # noqa: BLE001  (no adapter, Bluetooth off at the device ...)
            self.note = f"stopped: {e}"[:120]
            self.log(f"bluetooth LE bridge: {self.note}")
        finally:
            self.loop.close()
            self.loop = self.task = None
            self.holder.pop("bridge", None)

    def line(self):
        """(state, text) for the Bluetooth tile of the connect page, never better than what really happens."""
        if not self.wanted:
            return "off", "Off · tap to let BYTE use it"
        if not self.running():
            return "warn", f"Bluetooth LE is not running here ({self.note or 'not started'})"
        b = self.holder.get("bridge")
        if b is None:
            return "wait", "Starting Bluetooth LE …"
        return b.line()

    def state(self) -> dict:
        b = self.holder.get("bridge")
        st, text = self.line()
        phones = []
        if b is not None:
            try:
                phones = [{k: p.get(k) for k in ("name", "heard_s", "ok_s", "lookup", "lookups")} for p in b.state()]
            except Exception:   # noqa: BLE001  (bridge thread changes the table)
                phones = []
        return {"running": self.running(), "note": self.note, "line": text, "line_state": st, "phones": phones}
