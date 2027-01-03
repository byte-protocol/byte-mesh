"""Classic Bluetooth (RFCOMM) as a way for node links between computers, inside the node: no extra script, no pairing.

Runs while the owner allows Bluetooth (Ways to connect) on Linux and Windows (Python has AF_BLUETOOTH there):

  serve   waits on RFCOMM channel 23; every device that connects gets a normal node link of kind "bluetooth"
  dial    every few seconds: each known BYTE device without an open link is dialled on channel 23
  learn   every node tells its direct neighbours its own Bluetooth address (link message "bt_addr"), over any way;
          so two devices that met once (Wi-Fi, hotspot, cable, ESP32) find each other later over Bluetooth alone.
          Also known: config "bt_peers" [MAC, ...], POST /api/bluetooth/peer, paired phones/computers of a Linux host.

The link is the same byte stream as over Wi-Fi; only the kind "bluetooth" tells the app which way it runs (connect page,
contacts). mesh/bt_bridge.py stays as the manual tool.

Node inside the Android app (BYTE_BT_APP=<port>, owner 12.12.: every way carries everything): Python there has no Bluetooth
sockets, the app holds them (BtLinkBridge.java, same channel 23) and hands each link over as a local byte stream (AppBackend).
So a phone links with PCs, the Laptop and other phones over classic Bluetooth like over Wi-Fi: chat, calls, browser,
hosting, files, internet over a gateway, relays. Phones without a node keep Bluetooth LE lookups (mesh/ble_auto.py).

Fallen (11.12.2026, real PC <-> Laptop):
- Linux after a restart: the adapter takes connections only from paired devices ("Unacceptable BD_ADDR"), although
  hciconfig shows PSCAN; `btmgmt connectable on` fixes it (needs root: tried plain, then `sudo -n`; else the line says so).
- Windows: one big send while the other side also sends stalls one direction for good -> sends go out in 4 kB pieces.
- 15.12.2026 (task 1a02, PC <-> Phone C/Phone A every 25-50 s): at link start each side sent the whole ledger (950 kB) and all
  certificates (2 MB) in one message each; over Bluetooth (~50 kB/s) that takes 20-60 s, the receiver only counted whole
  messages as a sign of life and closed after 15 s, and the busy link held the heartbeat of every other link (the Wi-Fi
  links to the Phone B fell with it). Now: every received piece counts (link.py), slow ways get pages of 64 entries
  (node.SYNC_PAGE_SLOW), the heartbeat never waits for a busy link, certificates go only new ones on a quick return.
"""
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

CHANNEL = 23
PIECE = 4096
MAC = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")
TICK = 6            # seconds between dial rounds
RETRY = (15, 300)   # back-off after a failed dial: from 15 s doubling up to 5 min (a device that is away)
OS_RETRY = 900      # paired devices of the OS that never answered BYTE: at most every 15 min (most are no BYTE device)


def norm(mac):
    m = str(mac or "").strip().upper().replace("-", ":")
    if re.fullmatch(r"[0-9A-F]{12}", m):
        m = ":".join(m[i:i + 2] for i in range(0, 12, 2))
    return m if MAC.match(m) and m != "00:00:00:00:00:00" else ""


def supported():
    return APP is not None or (hasattr(socket, "AF_BLUETOOTH") and hasattr(socket, "BTPROTO_RFCOMM") and sys.platform != "darwin")


class AppBackend:
    """The node inside the Android app: Bluetooth sockets come from the app over 127.0.0.1:port (BtLinkBridge.java)."""

    def __init__(self, port):
        self.port = int(port)
        self.token = ""

    def _ask(self, words, timeout=8):
        c = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
        c.sendall(f"{self.token} {words}\n".encode())
        line = b""
        while not line.endswith(b"\n") and len(line) < 8192:
            d = c.recv(1)
            if not d:
                break
            line += d
        return c, line.decode("utf-8", "replace").strip()

    def info(self):
        c, line = self._ask("INFO")
        c.close()
        return json.loads(line or "{}")

    def dial(self, mac):
        c, line = self._ask(f"DIAL {mac}", timeout=25)
        if line != "OK":
            c.close()
            raise OSError(line[4:] if line.startswith("ERR") else "the app did not answer")
        c.settimeout(None)
        return c

    def accept(self):
        """Waits up to 60 s for a device that links in; (socket, mac) or (None, "")."""
        c, line = self._ask("ACCEPT", timeout=75)
        if not line.startswith("OK "):
            c.close()
            return None, ""
        c.settimeout(None)
        return c, line[3:]


APP = AppBackend(os.environ["BYTE_BT_APP"]) if os.environ.get("BYTE_BT_APP", "").isdigit() else None


def _run(cmd, timeout=6):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)


class ChunkSock:
    """The RFCOMM socket as the link sees it: sendall in 4 kB pieces, TCP options ignored, the send timeout kept
    (link.set_send_timeout: a piece that cannot leave in 15 s means the other side is gone)."""

    def __init__(self, s):
        self.s = s

    def sendall(self, data):
        for i in range(0, len(data), PIECE):
            self.s.sendall(data[i:i + PIECE])

    def setsockopt(self, level, opt, *a):
        if level == socket.SOL_SOCKET and opt == getattr(socket, "SO_SNDTIMEO", None):
            try:
                self.s.setsockopt(level, opt, *a)
            except (OSError, TypeError, ValueError):
                pass

    def __getattr__(self, k):
        return getattr(self.s, k)


class Rfcomm:
    def __init__(self, node, log=None):
        self.node = node
        self.log = log or (lambda t: None)
        self.want = False
        self.running = False
        self.note = ""
        self.own = ""
        self.srv = None
        self.lock = threading.Lock()
        self.path = os.path.join(getattr(node, "data_dir", ".") or ".", "bt-peers.json")
        self.peers = self._load()           # MAC -> {"id", "name", "src", "ok", "fail", "wait"}
        self.dialing = set()
        self.last_err = {}
        for m in (getattr(node, "cfg", {}) or {}).get("bt_peers", []) or []:
            if norm(m):
                self.peers.setdefault(norm(m), {"src": "config"})

    # ---------- store ----------
    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            return {norm(k): v for k, v in d.items() if norm(k)}
        except (OSError, ValueError):
            return {}

    def _save(self):
        try:
            keep = {k: {x: v[x] for x in ("id", "name", "src", "ok") if x in v} for k, v in self.peers.items()}
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(keep, f)
        except OSError:
            pass

    def learn(self, mac, peer_id="", name="", src="link"):
        """A neighbour told its Bluetooth address (link message bt_addr) or the owner added one."""
        m = norm(mac)
        if not m or m == self.own:
            return False
        with self.lock:
            e = self.peers.setdefault(m, {})
            new = e.get("id") != peer_id or e.get("name") != name
            if peer_id:
                e["id"] = peer_id
            if name:
                e["name"] = str(name)[:40]
            if src != "os" or "src" not in e:
                e["src"] = src
            e.pop("wait", None)
            e.pop("fail", None)
        if new:
            self._save()
        return True

    # ---------- own adapter ----------
    def _own_address(self):
        if APP is not None:   # Android hides the own address from apps (02:00:...): "app" stands for it, no bt_addr is sent
            APP.token = (getattr(self.node, "cfg", {}) or {}).get("token", "")
            d = APP.info()
            if not d.get("on"):
                return ""
            return norm(d.get("address")) or "app"
        if os.name == "nt":
            s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
            try:
                s.bind(("00:00:00:00:00:00", 0))
                return norm(s.getsockname()[0])
            except OSError:
                return ""
            finally:
                s.close()
        rc, out = _run(["bluetoothctl", "list"])
        m = re.search(r"Controller ([0-9A-Fa-f:]{17})", out)
        if not m:
            rc, out = _run(["hciconfig"])
            m = re.search(r"BD Address: ([0-9A-Fa-f:]{17})", out)
        return norm(m.group(1)) if m else ""

    def _connectable(self):
        """Linux: the adapter must take connections from unpaired devices, else every dial gets "Unacceptable BD_ADDR"."""
        if os.name == "nt" or APP is not None:
            return True
        rc, out = _run(["btmgmt", "info"])
        cur = next((ln for ln in out.splitlines() if "current settings" in ln), None)
        if cur is None or " connectable" in cur:
            return True
        for cmd in (["btmgmt", "connectable", "on"], ["sudo", "-n", "btmgmt", "connectable", "on"]):
            rc, out = _run(cmd)
            if rc == 0 and "connectable" in out.lower() and "fail" not in out.lower():
                self.log("bluetooth: adapter set to connectable (devices that are not paired may connect)")
                return True
        self.note = "the Bluetooth adapter only takes paired devices (needs: sudo btmgmt connectable on)"
        return False

    def _os_known(self):
        """Paired phones and computers of a Linux host (bluetoothctl): candidates, tried rarely. Never headsets/speakers."""
        if APP is not None:   # paired computers and phones of the phone
            try:
                return [(norm(m), n) for m, n, k in APP.info().get("bonded", []) if k in ("computer", "phone") and norm(m)]
            except (OSError, ValueError):
                return []
        if os.name == "nt":
            return []
        rc, out = _run(["bluetoothctl", "devices", "Paired"])
        if rc != 0:
            rc, out = _run(["bluetoothctl", "devices"])
        found = []
        for m, name in re.findall(r"Device ([0-9A-Fa-f:]{17}) (.*)", out):
            rc, info = _run(["bluetoothctl", "info", m], timeout=4)
            if re.search(r"Icon: (computer|phone)", info):
                found.append((norm(m), name.strip()))
        return found

    # ---------- control ----------
    def available(self):
        if not supported():
            self.note = "no classic Bluetooth sockets on this system"
            return False
        if os.environ.get("BYTE_BT_RFCOMM", "1") == "0" or "unittest" in sys.modules or "pytest" in sys.modules:
            self.note = "off in tests" if os.environ.get("BYTE_BT_RFCOMM", "1") != "0" else "off (BYTE_BT_RFCOMM=0)"
            return False
        return True

    def sync(self, want):
        with self.lock:
            self.want = bool(want)
            start = self.want and not self.running and self.available()
            if start:
                self.running = True
        if start:
            threading.Thread(target=self._main, daemon=True, name="bt-rfcomm").start()
        elif not self.want and self.srv is not None:
            try:
                self.srv.close()
            except OSError:
                pass

    def _main(self):
        try:
            self.own = self._own_address()
            if not self.own:
                self.note = "no Bluetooth adapter found (switched off?)"
                self.log(f"bluetooth: {self.note}")
                return
            self._connectable()
            for m, name in self._os_known():
                if m not in self.peers:
                    self.peers[m] = {"name": name, "src": "os"}
            threading.Thread(target=self._serve, daemon=True, name="bt-serve").start()
            self.note = "running"
            self.log(f"bluetooth: classic link way on (address {self.own}, channel {CHANNEL}, {len(self.peers)} known devices)")
            while self.want and getattr(self.node, "running", True):
                self._report()
                self._round()
                time.sleep(TICK)
        except Exception as e:   # noqa: BLE001  (a broken adapter must not stop the node)
            self.note = f"stopped: {e}"
            self.log(f"bluetooth: classic link way stopped ({e})")
        finally:
            self.running = False
            self._report()

    def _report(self):
        nb = getattr(self.node, "nearby", None)
        d = getattr(nb, "drivers", {}).get("bluetooth") if nb else None
        if d is not None and hasattr(d, "present_"):
            on = self.running and bool(self.own)
            d.present_ = on or d.present_
            if on:
                d.status = "ready"

    def _allowed(self):
        nb = getattr(self.node, "nearby", None)
        return nb is None or nb.allows_kind("bluetooth")

    # ---------- serve ----------
    def _serve(self):
        if APP is not None:
            return self._serve_app()
        while self.want:
            s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
            try:
                s.bind(("00:00:00:00:00:00" if os.name == "nt" else getattr(socket, "BDADDR_ANY", "00:00:00:00:00:00"), CHANNEL))
                s.listen(4)
                self.srv = s
                while self.want:
                    c, adr = s.accept()
                    if not self._allowed() or getattr(self.node, "update_blocked", False):
                        c.close()
                        continue
                    mac = norm(adr[0])
                    self.log(f"bluetooth: link from {mac}")
                    self._incoming(c, mac)
            except OSError as e:
                if self.want:
                    self.note = f"waiting on channel {CHANNEL} failed ({e}), retrying"
                    time.sleep(10)
            finally:
                self.srv = None
                try:
                    s.close()
                except OSError:
                    pass

    def _serve_app(self):
        while self.want:
            try:
                c, mac = APP.accept()
            except OSError as e:
                self.note = f"the app's Bluetooth does not answer ({e}), retrying"
                time.sleep(5)
                continue
            if c is None:
                continue
            if not self._allowed() or getattr(self.node, "update_blocked", False):
                c.close()
                continue
            mac = norm(mac)
            self.log(f"bluetooth: link from {mac}")
            self._incoming(c, mac)

    def _incoming(self, sock, mac):
        """A device linked in: run the link, then remember its address with its node id, so this side can dial it later
        too (a phone cannot tell its own address, so its neighbours learn it only from its incoming links)."""
        def run():
            th = self.node.attach_stream(ChunkSock(sock), False, "bluetooth", f"bt {mac}")
            for _ in range(30):
                th.join(1)
                l = next((l for l in list(self.node.links.values()) if getattr(l, "open", False) and l.kind == "bluetooth"
                          and getattr(l, "address", "") == f"bt {mac}"), None)
                if l is not None:
                    self.learn(mac, l.id, l.peer.get("name", ""), src="in")
                    return
        threading.Thread(target=run, daemon=True).start()

    # ---------- dial ----------
    def _linked(self, e):
        l = self.node.links.get(e.get("id") or "")
        return l is not None and getattr(l, "open", False)

    def _round(self):
        if not self._allowed() or getattr(self.node, "update_blocked", False):
            return
        t = time.time()
        for mac, e in list(self.peers.items()):
            if self._linked(e):
                e.pop("missing", None)
                continue
            if mac in self.dialing or t < e.get("wait", 0):
                continue
            # both sides dial each other: the lower address dials at once, the higher one only if no link came in 20 s
            if norm(self.own) and self.own > mac and e.get("id") and t - e.get("missing", t) < 20:
                e.setdefault("missing", t)
                continue
            self.dialing.add(mac)
            threading.Thread(target=self._dial, args=(mac, e), daemon=True).start()

    def _dial(self, mac, e):
        b = None
        try:
            t0 = time.time()
            if APP is not None:
                b = APP.dial(mac)
            else:
                b = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
                b.settimeout(12)
                b.connect((mac, CHANNEL))
                b.settimeout(None)
            e["ok"] = time.time()
            e.pop("fail", None)
            e.pop("wait", None)
            e.pop("missing", None)
            self.log(f"bluetooth: link to {e.get('name') or mac} ({(time.time() - t0) * 1000:.0f} ms to connect)")
            th = self.node.attach_stream(ChunkSock(b), True, "bluetooth", f"bt {mac}")
            th.join(30)
        except OSError as x:
            try:
                if b is not None:
                    b.close()
            except OSError:
                pass
            n = e.get("fail", 0) + 1
            e["fail"] = n
            e["wait"] = time.time() + (OS_RETRY if e.get("src") == "os" and not e.get("id")
                                       else min(RETRY[1], RETRY[0] * 2 ** min(n - 1, 5)))
            if self.last_err.get(mac) != str(x):
                self.last_err[mac] = str(x)
                if e.get("id"):
                    self.log(f"bluetooth: {e.get('name') or mac} not reachable ({x})")
        finally:
            self.dialing.discard(mac)
            self._save()

    # ---------- app ----------
    def state(self):
        t = time.time()
        links = [l for l in list(self.node.links.values()) if getattr(l, "open", False) and l.kind == "bluetooth"]
        names = [l.peer.get("name", "") for l in links]
        if not self.want:
            st, line = "off", "Off"
        elif not self.running:
            st, line = "warn", f"Classic Bluetooth does not run here ({self.note or 'not started'})"
        elif names:
            st, line = "on", "Connected over Bluetooth with " + ", ".join(names[:3])
        else:
            st, line = "wait", (f"Waiting over Bluetooth · {sum(1 for e in self.peers.values() if e.get('id'))} known devices, none in reach"
                                if self.peers else "Waiting over Bluetooth · no BYTE device known yet (meet once over any way)")
        if self.note and self.running and self.note != "running":
            line += f" · {self.note}"
        return {"running": self.running, "address": self.own, "channel": CHANNEL, "line": line, "line_state": st,
                "links": len(links),
                "known": [{"address": m, "name": e.get("name", ""), "linked": self._linked(e), "src": e.get("src", ""),
                           "ok_ago": int(t - e["ok"]) if e.get("ok") else None} for m, e in self.peers.items() if e.get("id") or e.get("src") != "os"]}
