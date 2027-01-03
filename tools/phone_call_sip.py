"""BYTE data call over a SIP line: the PC owns a VoIP phone number and answers the voice call itself.

Why: The owner has one phone that can place calls (Phone A, a flat-rate plan: calls to all home networks
incl. landline are included, special numbers are not). The other SIMs are «extra SIMs» of the same
number, so a second number is needed. A local VoIP landline number (e.g. sipcall free, prefix 032) that rings on the PC
over SIP is such a number: the PC answers, decodes the modem tones from the RTP stream (G.711 A-law/mu-law, 8 kHz) and
plays the BYTE answerer (`tools/phone_call_test.py`). No speaker, no microphone: the PCM lives only in the RTP socket.

    python tools/phone_call_sip.py register --server sip.example.invalid --user 0321234567 --login sipcall   (REGISTER only:
                                                                 prints the real status REGISTERED/FAILED, exit 0/2)
    python tools/phone_call_sip.py answer --server sip.example.invalid --user 0321234567 --login sipcall [--only-from 0791234567]
    python tools/phone_call_sip.py dial   --server ... --user ... --login sipcall --number +41... --ja     (costs money at the
                                                                                   VoIP provider: only with the owner's yes)

`--login NAME` takes the SIP password from the Assistant login store (assistant/tools/login.py, Brave/DPAPI), `--password-env VAR`
from an environment variable; the password is never printed. `--only-from` answers only a call whose caller id contains
that digit string and denies all others (the number is free, anybody may call it).

Audio depth: pyVoIP hands PCM as 8-bit linear (it transcodes to/from G.711 itself), so the modem signal is scaled to
`--level` (default 0.8 of full scale) to use those 8 bits; the far end's codec chain (AMR-WB in the mobile leg, then
G.711) is what `tools/phone_call_sip_loop.py --codec` simulates.

Needs: pip install pyVoIP (pure Python, tested 1.6.8), Python <= 3.12 (audioop). Status: written 12.12.2026, run only
against the local loop (`phone_call_sip_loop.py`); 12.12.2026 14:20 `register` added for the first real provider check
(sipcall free, account requested, credentials come by mail).
"""
import argparse
import audioop
import json
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh.phone.modem import Modem  # noqa: E402
from mesh.phone.realline import CallSocket, StreamLine  # noqa: E402
import phone_call_test as pct  # noqa: E402

try:
    from pyVoIP.VoIP import CallState, VoIPPhone
except ImportError:  # pragma: no cover
    CallState = VoIPPhone = None

# pyVoIP pads missing audio with 0x80 (= -128 as signed 8-bit; after a G.711 round trip 0x82): make it silence
_PAD = bytes.maketrans(b"\x80\x81\x82", b"\x00\x00\x00")
if sys.platform == "win32":        # 1 ms timer so pyVoIP's 20 ms RTP pacing holds (default sleep granularity 15.6 ms)
    import ctypes
    ctypes.windll.winmm.timeBeginPeriod(1)


class CallPipe:
    """rx/tx file-like for mesh.phone.realline.StreamLine on one pyVoIP call: s16le 8 kHz <-> pyVoIP 8-bit linear PCM.
    `codec` (mesh.phone.codec_sim name) is applied to what we send, to simulate the mobile leg in a local loop."""

    def __init__(self, call, codec=""):
        self.call, self.codec, self.buf = call, codec, b""
        self.rx_bytes = self.tx_bytes = 0
        self.lock = threading.Lock()
        if codec:
            from mesh.phone.codec_sim import through
            self._through = through
        threading.Thread(target=self._feed_silence, daemon=True).start()

    def _pending(self):
        """bytes written but not yet sent by pyVoIP's RTP sender"""
        try:
            rtp = self.call.RTPClients[0]
            return (rtp.outOffset - rtp.pmout.offset) - rtp.pmout.buffer.tell()
        except Exception:  # noqa: BLE001
            return 0

    def _feed_silence(self):
        """Keep the RTP sender fed with real silence (pyVoIP would send 0x80 = a DC step otherwise), at most about
        60 ms ahead so a burst written later is not delayed."""
        while self.call.state != CallState.ENDED:
            with self.lock:
                if self._pending() < 480:
                    self.call.write_audio(bytes(160))
            time.sleep(0.01)

    def read(self, n):
        while len(self.buf) < n:
            if self.call.state == CallState.ENDED:
                return b""
            try:
                b = self.call.read_audio(length=160, blocking=False)
            except Exception:  # noqa: BLE001 - the RTP client is gone with the call
                return b""
            if not b or b == b"\x80" * len(b):
                time.sleep(0.01)
                continue
            self.rx_bytes += len(b)
            self.buf += audioop.lin2lin(b.translate(_PAD), 1, 2)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def write(self, b):
        b = bytes(b)
        if self.codec:
            import numpy as np
            x = np.frombuffer(b, "<i2").astype(np.float32) / 32768
            b = (np.clip(self._through(x, self.codec), -1, 1) * 32767).astype("<i2").tobytes()
        self.tx_bytes += len(b) // 2
        with self.lock:
            self.call.write_audio(audioop.lin2lin(b, 2, 1))
        # block like a real line (FIFO to the sound card): return when the burst is on the air, so that the
        # stream's ack timers start at playout and the sender never queues minutes of audio
        while self._pending() > 480 and self.call.state != CallState.ENDED:
            time.sleep(0.02)

    def flush(self):
        pass


def local_ip(server):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((server, 5060))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def password(a):
    if a.password_env:
        return os.environ[a.password_env]
    if a.login:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "assistant", "tools"))
        import login  # noqa: E402
        return login.finde(a.login)["passwort"]
    return a.password or ""


def run_call(call, role, a, log, out):
    """One answered call: the BYTE test traffic over its RTP audio."""
    m = Modem(*pct.PROFILES[a.profile])
    pipe = CallPipe(call, a.codec)
    line = StreamLine(pipe, pipe, level=a.level)
    sock = CallSocket(line, m, 0 if role == "caller" else 1)
    t0 = time.time()
    log(f"{role}: Modem {a.profile} ({m.rate:.0f} bit/s raw), audio runs over RTP")
    err = ""
    try:
        res = pct.caller(sock, a.budget) if role == "caller" else pct.answerer(sock, a.budget, log)
    except Exception as e:  # noqa: BLE001 - keep the counters for the report
        res, err = [], repr(e)
        log(f"{role}: Abbruch {err}")
    finally:
        sock.close()
    r = {"role": role, "profile": a.profile, "raw_bps": m.rate, "steps": res, "error": err, "counters": sock.report(),
         "line": {"segments": line.segments, "rx_s": round(line.rx_seconds, 1), "tx_s": round(line.tx_seconds, 1),
                  "noise_floor": round(line.floor or 0, 5)},
         "rtp_in_samples": pipe.rx_bytes, "rtp_out_samples": pipe.tx_bytes,
         "wall_s": round(time.time() - t0, 1), "end": time.strftime("%Y-%m-%d %H:%M:%S")}
    out.update(r)
    return r


def caller_id(call):
    try:
        h = call.request.headers.get("From", {})
        return str(h.get("number") or h.get("raw") or h)
    except Exception:  # noqa: BLE001
        return "?"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=["register", "answer", "dial"])
    ap.add_argument("--server", required=True)
    ap.add_argument("--port", type=int, default=5060)
    ap.add_argument("--user", required=True)
    ap.add_argument("--login", help="name in the Assistant login store (password never printed)")
    ap.add_argument("--password-env")
    ap.add_argument("--password", help="tests only")
    ap.add_argument("--my-ip", default="")
    ap.add_argument("--sip-port", type=int, default=5060)
    ap.add_argument("--rtp-low", type=int, default=10000)
    ap.add_argument("--rtp-high", type=int, default=10100)
    ap.add_argument("--only-from", default="", help="answer only when the caller id contains these digits")
    ap.add_argument("--number", help="dial: number to call (E.164)")
    ap.add_argument("--ja", action="store_true", help="dial: the owner's yes to this call (it costs at the VoIP provider)")
    ap.add_argument("--profile", default="fsk16x16", choices=sorted(pct.PROFILES))
    ap.add_argument("--budget", type=float, default=280.0)
    ap.add_argument("--wait", type=float, default=600.0, help="answer: seconds to wait for the call")
    ap.add_argument("--level", type=float, default=0.8)
    ap.add_argument("--codec", default="", help="loop tests only: codec_sim name applied to the sent audio")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    if VoIPPhone is None:
        sys.exit("pyVoIP fehlt: pip install pyVoIP")
    log = lambda s: print(f"{time.strftime('%H:%M:%S')} {s}", flush=True)  # noqa: E731
    out = {"server": a.server, "user": a.user, "calls": []}
    done = threading.Event()

    def on_call(call):
        cid = caller_id(call)
        if a.only_from and a.only_from not in cid.replace(" ", ""):
            log(f"Call from {cid}: not allowed, rejected")
            call.deny()
            return
        log(f"Call from {cid}: nehme ab")
        call.answer()
        r = {}
        try:
            run_call(call, "answerer", a, log, r)
        finally:
            r["caller_id"] = cid
            out["calls"].append(r)
            try:
                call.hangup()
            except Exception:  # noqa: BLE001
                pass
            done.set()

    phone = VoIPPhone(a.server, a.port, a.user, password(a), myIP=a.my_ip or local_ip(a.server),
                      callCallback=on_call, sipPort=a.sip_port, rtpPortLow=a.rtp_low, rtpPortHigh=a.rtp_high)
    try:
        phone.start()
    except Exception as e:  # noqa: BLE001 - wrong password, no route, server refuses: say so instead of "registered"
        status = phone.get_status().name if hasattr(phone, "get_status") else "FAILED"
        log(f"SIP-Registrierung fehlgeschlagen als {a.user}@{a.server}: {status} {e!r}")
        out.update({"status": status, "error": repr(e), "end": time.strftime("%Y-%m-%d %H:%M:%S")})
        print(json.dumps(out, ensure_ascii=False, indent=1), flush=True)
        if a.out:
            with open(a.out, "w") as f:
                json.dump(out, f, ensure_ascii=False, indent=1)
        sys.exit(2)
    status = phone.get_status().name if hasattr(phone, "get_status") else "?"
    out["status"] = status
    log(f"SIP REGISTER als {a.user}@{a.server}: {status}")
    try:
        if a.role == "register":
            # pyVoIP swallows REGISTER failures (retries on a timer, FAILED only after its threshold), so poll the
            # status: REGISTERED = ok, FAILED or still REGISTERING after --wait s = not registered (exit 2)
            t0 = time.time()
            while time.time() - t0 < min(a.wait, 120.0):
                status = phone.get_status().name if hasattr(phone, "get_status") else status
                if status in ("REGISTERED", "FAILED"):
                    break
                time.sleep(0.2)
            out["status"], out["register_s"] = status, round(time.time() - t0, 1)
            out["end"] = time.strftime("%Y-%m-%d %H:%M:%S")
            log(f"Status after {time.time() - t0:.1f} s: {status}" + ("" if status == "REGISTERED" else " (not registered)"))
        elif a.role == "answer":
            log(f"warte bis {a.wait:.0f} s auf einen Anruf" + (f" von {a.only_from}" if a.only_from else ""))
            done.wait(a.wait)
            if not done.is_set():
                log("kein Anruf")
        else:
            if not a.ja:
                sys.exit("dial: nur mit --ja (the owner's Ja zu genau diesem Anruf; kostet beim VoIP-Anbieter)")
            call = phone.call(a.number)
            t0 = time.time()
            while call.state not in (CallState.ANSWERED, CallState.ENDED) and time.time() - t0 < 60:
                time.sleep(0.2)
            if call.state == CallState.ANSWERED:
                r = {}
                try:
                    run_call(call, "caller", a, log, r)
                finally:
                    out["calls"].append(r)
                    call.hangup()
            else:
                log("not answered")
    finally:
        # pyVoIP's stop() blocks on the de-REGISTER when the server never answered: give it 5 s, then move on
        t = threading.Thread(target=phone.stop, daemon=True)
        t.start()
        t.join(5)
        if t.is_alive():
            log("stop: server does not answer, aborting unregister")
    print(json.dumps(out, ensure_ascii=False, indent=1), flush=True)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(out, f, ensure_ascii=False, indent=1)
    if a.role == "register":
        sys.stdout.flush()
        os._exit(0 if out.get("status") == "REGISTERED" else 2)   # hung pyVoIP timers must not keep us alive


if __name__ == "__main__":
    main()
