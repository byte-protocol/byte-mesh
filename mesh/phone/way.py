"""The way «Phone call» (owner 12.12.2026 00:18): connect to one BYTE device over an ordinary voice call.

The voice line carries the audio modem of `mesh/phone` (tones, like the way Sound, but inside a call); on top runs the normal
node link (`Node.attach_stream`, kind `call`), so the call carries everything the other ways carry: chat, pages, search,
receipts, relayed data, internet through a gateway. Only slowly: a few hundred bit/s (docs/PHONE_CALL.md).

One module, one file boundary. The node only calls `PhoneWay` and offers `/api/phone*`:

- Number book: BYTE key of a contact -> phone number, only on this device (the `SmsBook`, `sms.json`); never sent into
  the mesh, never in a link address.
- Switch: `on` (cfg `phone_way`), the same as the other ways; while on, the way `call` is allowed in the surroundings scan.
- A call: `dial(to=<contact id> | number=...)` -> the line provider of this device places the call and gives us the audio
  (PCM, 8 kHz mono). On it: `CallSocket` (reliable stream with frame counters, mesh/phone/realline.py) -> link handshake.
  State in `/api/phone`: idle, dialing, ringing, active (call up, modem syncing), linked (BYTE link up), ended, failed.
- Line providers (which one a device has decides `present`):
  * `phone_b`     AssistantOS phone with the MTK modem of assistant `tools/phone_b_linux` (AT over the kept-open channel
               `/run/modem_at.cmd`, call audio through the FIFOs of `anruf_ton bruecke`). Dials and hangs up itself.
  * `app`      the app of the device places the call (Android: the phone's own dialer on speaker) and moves the audio:
               microphone -> POST /api/phone/pcm, the answer -> loudspeaker. Works on any phone without root; the call
               audio goes the acoustic way through speaker and microphone, so it is the slowest line.
  * `sim`      two nodes in one process (tests): the line is simulated, numbers are looked up in `SIM_BOOK`.
  * none       computers without a phone line: the way is listed as not possible («No phone line on this device»).
Costs: an ordinary call, billed by the phone company to the caller; the app checks the number with its cost guard
(ui/phone.js) before dialing, the node only dials numbers in E.164 form. The phone company sees that a call happens and
how long; the content is encrypted end to end (link handshake inside the audio).
"""
import base64
import os
import queue
import threading
import time

# numpy and reedsolo (the modem) are imported only when a call starts: a node without them (the Python inside the Android
# app has no numpy yet) must still start, and its way says plainly that the modem is missing.


def modem_missing():
    """'' when the modem can run here, else the name of the missing package."""
    for name in ("numpy", "reedsolo"):
        try:
            __import__(name)
        except ImportError:
            return name
    return ""

STATES = ("idle", "dialing", "ringing", "active", "linked", "ended", "failed")
RATE_MODEM = (16, 16)          # the robust profile of the real-line test (16 tones, 16 ms symbols)
LINK_WAIT = 240                # seconds a call may stay «active» without the BYTE link coming up
SIM_BOOK = {}                  # number -> PhoneWay, only for the sim provider (tests)


def _e164(number, home) -> str:
    from ..sms import check_number
    return check_number(number, home)


# ---------------------------------------------------------------- lines (where the call audio comes from and goes to)
class _PipeRx:
    """A file-like read end fed by `push(bytes)` (app PCM over HTTP, or a test pump). read(n) blocks until n bytes or close."""

    def __init__(self):
        self.q = queue.Queue()
        self.buf = bytearray()
        self.closed = False

    def push(self, b: bytes):
        if b:
            self.q.put(bytes(b))

    def read(self, n: int) -> bytes:
        while len(self.buf) < n and not self.closed:
            try:
                self.buf += self.q.get(timeout=0.5)
            except queue.Empty:
                continue
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def close(self):
        self.closed = True
        self.q.put(b"")


class _PipeTx:
    """A file-like write end whose bytes are collected with `take()` (GET by the app, or a test pump)."""

    def __init__(self):
        self.buf = bytearray()
        self.lock = threading.Lock()

    def write(self, b: bytes):
        with self.lock:
            self.buf += b

    def flush(self):
        pass

    def take(self, max_bytes=None) -> bytes:
        with self.lock:
            n = len(self.buf) if max_bytes is None else min(max_bytes, len(self.buf))
            out = bytes(self.buf[:n])
            del self.buf[:n]
            return out


class SimProvider:
    """Two PhoneWays in one process: `dial` pairs their simulated lines (mesh/phone/stream.py SimLine)."""
    kind = "sim"

    def __init__(self, way, channel=None, drop=0.0):
        self.way, self.channel, self.drop = way, channel, drop

    def present(self):
        return True

    def dial(self, number):
        from .stream import SimLine
        peer = SIM_BOOK.get(number)
        if peer is None or peer is self.way:
            raise ValueError("Nobody answers at this number")
        la, lb = SimLine.pair(self.channel, self.drop)
        self.lines = (la, lb)
        peer.incoming(lb, self.way.my_number or "withheld")
        return la

    def hangup(self):
        for l in getattr(self, "lines", ()):   # the call is over for both ends (a real line ends on both phones too)
            l.closed = True
        self.lines = ()


class AppProvider:
    """The app places the call and moves the PCM over HTTP (POST /api/phone/pcm). `dial` only hands the number back."""
    kind = "app"

    def __init__(self, way):
        self.way = way
        self.rx = self.tx = None
        self.present_ = False
        self.state = "absent"

    def present(self):
        return self.present_

    def dial(self, number):
        return None   # the app dials; the audio starts with /api/phone/line {on: true}

    def open_line(self):
        from .realline import StreamLine
        self.rx, self.tx = _PipeRx(), _PipeTx()
        return StreamLine(self.rx, self.tx, level=0.6)

    def hangup(self):
        if self.rx:
            self.rx.close()
        self.rx = self.tx = None


class PhoneBProvider:
    """AssistantOS (Phone B): the MTK modem of assistant tools/phone_b_linux. Needs the modem started (`modem.sh start`), the AT channel
    kept open (`modem_at.py`, FIFO /run/modem_at.cmd, log /run/modem_at.log) and `anruf_ton` in the modem chroot."""
    kind = "phone_b"
    CMD, LOG, CH = "/run/modem_at.cmd", "/run/modem_at.log", "/run/modem_ch"

    def __init__(self, way):
        self.way = way
        self.rx = self.tx = None

    def present(self):
        return os.path.exists("/dev/ttyC0") and os.path.exists(self.CH + "/anruf_ton")

    def at(self, cmd):
        with open(self.CMD, "w") as f:
            f.write(cmd + "\n")

    def _log_tail(self, n=40):
        try:
            with open(self.LOG, encoding="latin-1") as f:
                return f.readlines()[-n:]
        except OSError:
            return []

    def dial(self, number):
        from .realline import StreamLine
        if not os.path.exists(self.CMD):
            raise ValueError("Modem channel not open on this phone (modem_at.py)")
        for p in ("tx.fifo", "rx.fifo"):
            path = os.path.join(self.CH, p)
            if not os.path.exists(path):
                os.mkfifo(path)
        self.at("ATD" + number + ";")
        open(os.path.join(self.CH, "run", "anruf_ton.an"), "w").close()
        env = "env LD_LIBRARY_PATH=/vendor/lib:/system/lib/vndk-29:/system/lib/vndk-sp-29:/system/lib LD_PRELOAD=/prop_shim.so"
        os.system(f"({env} chroot {self.CH} /anruf_ton bruecke 8000 /tx.fifo /rx.fifo > /run/anruf_ton.log 2>&1 &)")
        end = time.time() + 75
        while time.time() < end:
            self.at("AT+CLCC")
            time.sleep(1)
            tail = "".join(self._log_tail())
            if any(x in tail for x in ("NO CARRIER", "BUSY", "NO ANSWER")):
                self.hangup()
                raise ValueError("Call not answered")
            if "+CLCC: 1,0,0," in tail:
                break
        else:
            self.hangup()
            raise ValueError("Call not answered")
        self.tx = open(os.path.join(self.CH, "tx.fifo"), "wb", buffering=0)
        self.rx = open(os.path.join(self.CH, "rx.fifo"), "rb", buffering=0)
        return StreamLine(self.rx, self.tx)

    def hangup(self):
        try:
            os.unlink(os.path.join(self.CH, "run", "anruf_ton.an"))
        except OSError:
            pass
        try:
            self.at("ATH")
        except OSError:
            pass
        for f in (self.rx, self.tx):
            try:
                f and f.close()
            except OSError:
                pass
        self.rx = self.tx = None


# ---------------------------------------------------------------- the way
class PhoneWay:
    def __init__(self, node, provider=None):
        self.node = node
        self.lock = threading.Lock()
        self.call = None             # {"state", "to", "name", "number", "since", "role", "error", ...}
        self.sock = None
        self.line = None
        self.my_number = None        # only for the sim book (tests) and as caller id text, never sent into the mesh
        self.on_changed = None
        self.provider = provider or self._detect()

    # ---- which line this device has
    def _detect(self):
        cfg = self.node.cfg.get("phone_line") or {}
        kind = cfg.get("kind")
        if kind == "sim":
            return SimProvider(self)
        if kind == "phone_b" or (kind is None and os.path.exists("/dev/ttyC0") and os.path.exists(PhoneBProvider.CH)):
            return PhoneBProvider(self)
        return AppProvider(self)

    @property
    def on(self) -> bool:
        return bool(self.node.cfg.get("phone_way"))

    def present(self) -> bool:
        return bool(self.provider and self.provider.present()) and not modem_missing()

    def set_on(self, on: bool):
        self.node.cfg["phone_way"] = bool(on)
        try:
            self.node.save_cfg()
        except Exception:   # noqa: BLE001  tests without a saved config
            pass
        nb = self.node.nearby
        with nb.lock:
            if on:
                nb.allowed.add("call")
            else:
                nb.allowed.discard("call")
            nb._save()
        if not on:
            self.hangup("switched off")
        self.node.event("phone", "Phone call way " + ("on" if on else "off"))
        return self.state()

    def report(self, present, state=None):
        """The platform (Android shell through the app) says whether this device has a phone line for BYTE."""
        if isinstance(self.provider, AppProvider):
            self.provider.present_ = bool(present)
            self.provider.state = state or ("ready" if present else "absent")
        return self.state()

    # ---- numbers of contacts (only here)
    def book(self):
        return self.node.sms.book

    def set_number(self, to, number):
        self.book().set_number(to, number)
        return self.state()

    def numbers(self):
        """Contact id -> number for the contacts this node knows (accepted contacts and own devices)."""
        ids = set(self.node.contact_book.list()) | set(self.node.own.members())
        d = self.book().d.get("numbers", {})
        return {i: n for i, n in d.items() if i in ids}

    # ---- a call
    def way(self):
        """The entry of the way for /api/status phone_way and the contacts page."""
        present = self.present()
        kind = getattr(self.provider, "kind", "none")
        if not present:
            line = (f"The BYTE node here has no modem yet ({modem_missing()} missing)" if modem_missing()
                    else "No phone line on this device" if kind != "app" else "Needs a phone with a SIM (the app places the call)")
        elif self.call and self.call["state"] in ("dialing", "ringing", "active", "linked"):
            line = self._line_text(self.call)
        else:
            line = "Ready · tap to call a contact or a number" if self.on else "Off · tap to let BYTE use phone calls"
        return {"id": "call", "title": "Phone call", "allowed": self.on, "present": present, "kind": kind,
                "state": ("ready" if self.on else "off") if present else "absent", "line": line}

    @staticmethod
    def _line_text(c):
        who = c.get("name") or c.get("number") or "the other side"
        return {"dialing": f"Calling {who} …", "ringing": f"{who} is calling …", "active": f"In the call with {who} · modem syncing",
                "linked": f"Connected with {who} over the phone call" + (f" · {c['bps']} bit/s" if c.get("bps") else ""),
                "ended": f"Call with {who} ended", "failed": f"Call to {who} failed" + (f": {c['error']}" if c.get("error") else "")}.get(c["state"], "")

    def state(self):
        c = dict(self.call) if self.call else {"state": "idle"}
        if self.sock is not None and c["state"] in ("active", "linked"):
            c["bytes_in"], c["bytes_out"] = self.sock.bytes_in, self.sock.bytes_out
            dt = max(1.0, time.time() - c.get("since", time.time()))
            c["bps"] = int(8 * (self.sock.bytes_in + self.sock.bytes_out) / dt)
        c["line"] = self._line_text(c) if c["state"] != "idle" else ""
        return {"way": self.way(), "call": c, "numbers": self.numbers(), "my_number": self.my_number, "home": self.book().home,
                "can_dial": self.present() and self.on and (not self.call or self.call["state"] in ("idle", "ended", "failed")),
                "app_dials": isinstance(self.provider, AppProvider)}

    def dial(self, to=None, number=None):
        """Start a call to a contact (its saved number) or to a number. Returns the state; with the app provider the
        state carries `app_dial`: the number the app has to call itself."""
        if not self.on:
            raise ValueError("Switch on the way Phone call first")
        if not self.present():
            raise ValueError("No phone line on this device")
        if self.call and self.call["state"] in ("dialing", "ringing", "active", "linked"):
            raise ValueError("A call is running already")
        name = ""
        if to:
            number = number or self.book().number(to)
            if not number:
                raise ValueError("No phone number saved for this contact")
            name = self.node.name_of(to)
        if not number:
            raise ValueError("Pick a contact or type a number")
        number = _e164(number, self.book().home)
        self.call = {"state": "dialing", "to": to, "name": name, "number": number, "since": time.time(), "role": "caller"}
        self.node.event("phone", f"Calling {name or 'a number'} to connect over the phone line")
        try:
            line = self.provider.dial(number)
        except ValueError as e:
            self.call.update(state="failed", error=str(e))
            raise
        if line is not None:
            self._run(line, initiator=True)
        st = self.state()
        if line is None:
            st["app_dial"] = number
        return st

    def incoming(self, line, number="withheld"):
        """A call came in and its audio is on `line` (sim: at once; phone_b/app: when the device answered)."""
        self.call = {"state": "ringing", "to": None, "name": "", "number": number, "since": time.time(), "role": "answerer"}
        if not self.on:
            self.call.update(state="failed", error="Phone call way is off")
            return self.state()
        self._run(line, initiator=False)
        return self.state()

    def line_on(self, side="caller"):
        """App provider: the call is up at the phone, the app starts moving PCM now."""
        if not isinstance(self.provider, AppProvider):
            raise ValueError("This device moves the call audio itself")
        if side == "answer" or not self.call or self.call["state"] not in ("dialing",):
            self.call = {"state": "ringing", "to": None, "name": "", "number": "withheld", "since": time.time(), "role": "answerer"}
            initiator = False
        else:
            initiator = True
        self._run(self.provider.open_line(), initiator)
        return self.state()

    def pcm(self, b64_in: str) -> str:
        """App provider: microphone PCM in (s16le mono 8 kHz, base64), loudspeaker PCM out (same form, may be empty)."""
        p = self.provider
        if not isinstance(p, AppProvider) or p.rx is None:
            return ""
        if b64_in:
            p.rx.push(base64.b64decode(b64_in))
        return base64.b64encode(p.tx.take(16000 * 2)).decode()   # at most 2 s per round

    def _run(self, line, initiator):
        from .modem import Modem
        from .realline import CallSocket
        self.line = line
        m = Modem(*RATE_MODEM)
        self.sock = CallSocket(line, m, 0 if initiator else 1)
        self.call.update(state="active", since=time.time())
        self.node.attach_stream(self.sock, initiator, "call", "call")
        threading.Thread(target=self._watch, args=(self.sock,), daemon=True).start()

    def _watch(self, sock):
        """Follow the link: linked when the handshake is through, ended when the stream or the link closes."""
        t0 = time.time()
        linked = None
        while not sock.closed and self.sock is sock:
            if getattr(self.line, "closed", False):   # the audio ended: the phone call is over
                self.hangup("call ended")
                return
            if linked is None:
                l = next((l for l in list(self.node.links.values()) if l.open and l.kind == "call"), None)
                if l is not None:
                    linked = l
                    self.call.update(state="linked", to=self.call.get("to") or l.id, name=self.call.get("name") or l.peer.get("name", ""))
                    self.node.event("phone", f"BYTE link over the phone call with {l.peer.get('name', '')}")
                elif time.time() - t0 > LINK_WAIT:
                    self.hangup("no BYTE link within %d s" % LINK_WAIT)
                    return
            elif not linked.open:
                self.hangup("link closed")
                return
            time.sleep(1.0)
        if self.call and self.call["state"] in ("active", "linked"):
            self.call.update(state="ended")

    def hangup(self, why=""):
        with self.lock:
            sock, self.sock = self.sock, None
            line, self.line = self.line, None
        if sock is not None:
            sock.close()
        if line is not None and hasattr(line, "closed"):
            line.closed = True
        try:
            self.provider.hangup()
        except Exception:   # noqa: BLE001  a half-open modem must never break the node
            pass
        for l in list(self.node.links.values()):
            if l.kind == "call" and l.open:
                l.close()
        if self.call and self.call["state"] not in ("ended", "failed"):
            self.call.update(state="failed" if why and "no BYTE link" in why else "ended", error=why or None)
            self.node.event("phone", "Phone call ended" + (f": {why}" if why else ""))
        return self.state()

    # ---- HTTP (node.py routes /api/phone* here)
    def api(self, method, path, d):
        sub = path[len("/api/phone"):].strip("/")
        if method == "GET":
            return self.state()
        if sub == "on":
            return self.set_on(bool(d.get("on")))
        if sub == "number":
            return self.set_number(str(d["to"]), str(d["number"]))
        if sub == "dial":
            return self.dial(d.get("to"), d.get("number"))
        if sub == "hangup":
            return self.hangup("hung up")
        if sub == "line":
            return self.hangup("hung up") if d.get("on") is False else self.line_on(d.get("side", "caller"))
        if sub == "pcm":
            return {"pcm": self.pcm(d.get("pcm", ""))}
        if sub == "report":
            return self.report(bool(d.get("present")), d.get("state"))
        raise ValueError("unknown phone call request")
