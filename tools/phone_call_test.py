"""Real data call: BYTE traffic and internet through a gateway over a normal voice call, with rate and error rate.

Both ends run this script on the PCM of the call (s16le mono, 8 kHz; see mesh/phone/realline.py for where it comes from):

    caller   (Phone B, AssistantOS):  python3 tools/phone_call_test.py caller   --rx RX --tx TX --out result.json
    answerer (Laptop, gateway): python3 tools/phone_call_test.py answerer --rx RX --tx TX --out result.json

The caller sends, one after the other, over one reliable stream (CallSocket = PhoneSocket with frame counters):
  1. a BYTE chat message                          -> answerer confirms with its SHA-256
  2. a request for a .byte page                   -> answerer sends the page (BYTE codebook text, deflate)
  3. a request for an internet page (gateway)     -> answerer fetches it over its own internet and sends it back
Every message is a BYTE slow-way message (mesh.codebook.pack). Per step: bytes both ways, seconds, payload bit/s,
and an integrity check (SHA-256). At the end both sides write their frame counters (repeats = frame loss after FEC,
Reed-Solomon corrections = byte error rate before FEC). Payload rates count only the useful bytes of the step.
--sim runs both ends here over a simulated line (codec optional), for a dry run without a call.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import codebook  # noqa: E402
from mesh.phone.modem import Modem  # noqa: E402
from mesh.phone.realline import CallSocket, StreamLine  # noqa: E402

PROFILES = {"fsk16x16": (16, 16), "fsk16x30": (16, 30), "fsk16x10": (16, 10)}
CHAT = "Hello the owner, this BYTE message comes by data call from Phone B over the voice network. Regards, Assistant"
PAGE_NAME = "anruf.byte"
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>anruf.byte</title></head><body>
<h1>anruf.byte</h1><p>This small page sits on the BYTE node on the other side of the call and arrives as a
BYTE message through an ordinary voice call: modem tones instead of voice, Reed-Solomon against errors,
retransmission of lost pieces, end-to-end check with SHA-256.</p>
<ul><li>Path: Phone B (AssistantOS, carrier SIM) - mobile network - Phone A - Bluetooth hands-free - laptop</li>
<li>No internet, no Wi-Fi, no router on this path.</li><li>Cost: an ordinary call.</li></ul>
<p>Good for chat, receipts, search cards and small pages; images and videos are too large for it.</p></body></html>
"""
WEB_URL = "http://example.com/"


def send_msg(sock, header, raw=b""):
    m = codebook.pack(header, raw)
    sock.sendall(struct.pack(">H", len(m)) + m)
    return len(m) + 2


def recv_exact(sock, n, deadline):
    out = b""
    while len(out) < n:
        sock.settimeout(max(0.1, deadline - time.time()))
        b = sock.recv(n - len(out))
        if not b:
            raise EOFError("stream closed")
        out += b
    return out


def recv_msg(sock, deadline):
    n = struct.unpack(">H", recv_exact(sock, 2, deadline))[0]
    h, raw = codebook.unpack(recv_exact(sock, n, deadline))
    return h, raw, n + 2


def step(name, sock, header, raw, deadline, check):
    t0 = time.time()
    sent = send_msg(sock, header, raw)
    h, back, got = recv_msg(sock, deadline)
    secs = time.time() - t0
    ok, detail = check(h, back)
    useful = sent + got
    r = {"step": name, "ok": ok, "detail": detail, "bytes_sent": sent, "bytes_back": got, "seconds": round(secs, 1),
         "payload_bps": round(useful * 8 / secs, 1) if secs else None, "at": time.strftime("%H:%M:%S")}
    print(json.dumps(r, ensure_ascii=False), flush=True)
    return r


def caller(sock, budget):
    deadline = time.time() + budget
    res = []
    sha = hashlib.sha256(CHAT.encode()).hexdigest()
    res.append(step("byte_chat", sock, {"t": "chat", "to": "daniel.byte"}, codebook.pack_text(CHAT), deadline,
                    lambda h, b: (h.get("sha") == sha, f"Quittung sha {h.get('sha', '')[:12]}")))

    def page_ok(h, b):
        text = codebook.unpack_text(b)
        return hashlib.sha256(text.encode()).hexdigest() == h.get("sha"), f"{len(text)} Zeichen, sha {h.get('sha', '')[:12]}"
    res.append(step("byte_page", sock, {"t": "get", "name": PAGE_NAME}, b"", deadline, page_ok))

    def web_ok(h, b):
        body = codebook.unpack_text(b) if b else ""
        good = hashlib.sha256(body.encode()).hexdigest() == h.get("sha") and h.get("status") == 200
        title = body.split("<title>")[1].split("</title>")[0] if "<title>" in body else ""
        return good, f"HTTP {h.get('status')}, {len(body)} Zeichen, Titel «{title}», Gateway-Abruf {h.get('fetch_ms')} ms"
    res.append(step("internet_gateway", sock, {"t": "web", "url": WEB_URL}, b"", deadline, web_ok))
    send_msg(sock, {"t": "bye"})
    time.sleep(6)
    return res


def fetch(url):
    """Gateway fetch over the own internet; if that fails and BYTE_GW_VIA=host:port is set (a TCP forward to the
    target, e.g. an SSH reverse tunnel through another computer), the same request goes through that forward."""
    try:
        with urllib.request.urlopen(url, timeout=15) as r:
            return r.read(200000).decode("utf-8", "replace"), r.status, "eigenes Internet"
    except Exception as e:  # noqa: BLE001 - the error goes back to the caller as status
        err = repr(e)[:80]
    via = os.environ.get("BYTE_GW_VIA")
    if not via:
        return "", err, "eigenes Internet"
    u = urllib.parse.urlsplit(url)
    req = urllib.request.Request(f"http://{via}{u.path or '/'}", headers={"Host": u.netloc})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.read(200000).decode("utf-8", "replace"), r.status, f"Weiterleitung {via}"
    except Exception as e:  # noqa: BLE001
        return "", f"{err} / {repr(e)[:60]}", f"Weiterleitung {via}"


def answerer(sock, budget, log):
    deadline = time.time() + budget
    served = []
    while time.time() < deadline:
        try:
            h, raw, n = recv_msg(sock, deadline)
        except (EOFError, OSError) as e:
            log(f"Ende: {e!r}")
            break
        t = h.get("t")
        if t == "chat":
            text = codebook.unpack_text(raw)
            log(f"Chat angekommen: {text!r}")
            send_msg(sock, {"t": "ok", "sha": hashlib.sha256(text.encode()).hexdigest()})
        elif t == "get":
            send_msg(sock, {"t": "page", "name": h.get("name"), "sha": hashlib.sha256(PAGE.encode()).hexdigest()},
                     codebook.pack_text(PAGE))
        elif t == "web":
            t0 = time.time()
            body, status, via = fetch(h.get("url"))
            ms = int((time.time() - t0) * 1000)
            log(f"Gateway: {h.get('url')} -> {status}, {len(body)} Zeichen in {ms} ms ({via})")
            send_msg(sock, {"t": "webr", "status": status, "fetch_ms": ms,
                            "sha": hashlib.sha256(body.encode()).hexdigest()}, codebook.pack_text(body))
        elif t == "bye":
            log("Anrufer fertig")
            time.sleep(8)
            break
        served.append({"t": t, "bytes": n, "at": time.strftime("%H:%M:%S")})
    return served


def frame_error(a, b):
    """Frame error rate after FEC per direction: frames the receiver decoded against frames the sender put on the line."""
    def one(tx, rx):
        sent = tx.get("data_frames_sent", 0) + tx.get("ack_frames_sent", 0)
        return round(1 - rx.get("frames_rx_ok", 0) / sent, 3) if sent else None
    return {"caller_to_answerer": one(a, b), "answerer_to_caller": one(b, a)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=["caller", "answerer", "sim"])
    ap.add_argument("--rx")
    ap.add_argument("--tx")
    ap.add_argument("--out")
    ap.add_argument("--profile", default="fsk16x16", choices=sorted(PROFILES))
    ap.add_argument("--budget", type=float, default=280.0)
    ap.add_argument("--codec", default="", help="sim only: mesh.phone.codec_sim codec name")
    a = ap.parse_args(argv)
    m = Modem(*PROFILES[a.profile])
    log = lambda s: print(f"{time.strftime('%H:%M:%S')} {s}", flush=True)  # noqa: E731
    t0 = time.time()
    if a.role == "sim":
        import io
        import queue as _q
        through = None
        if a.codec:
            from mesh.phone.codec_sim import through

        class Pipe(io.RawIOBase):
            """blocking byte pipe with a codec on whole writes"""
            def __init__(self):
                self.q, self.buf = _q.Queue(), b""

            def write(self, b):
                import numpy as np
                if a.codec:
                    x = np.frombuffer(bytes(b), "<i2").astype(np.float32) / 32768
                    b = (np.clip(through(x, a.codec), -1, 1) * 32767).astype("<i2").tobytes()
                self.q.put(bytes(b) + bytes(1600))
                return len(b)

            def read(self, n):
                while len(self.buf) < n:
                    try:
                        self.buf += self.q.get(timeout=0.05)
                    except _q.Empty:
                        self.buf += bytes(n - len(self.buf))     # silence like a real line
                out, self.buf = self.buf[:n], self.buf[n:]
                return out

            def flush(self):
                pass
        ab, ba = Pipe(), Pipe()
        sa = CallSocket(StreamLine(ba, ab), m, 0)
        sb = CallSocket(StreamLine(ab, ba), m, 1)
        th = threading.Thread(target=answerer, args=(sb, a.budget, log), daemon=True)
        th.start()
        res = caller(sa, a.budget)
        th.join(20)
        out = {"role": "sim", "codec": a.codec, "profile": a.profile, "raw_bps": m.rate, "steps": res,
               "caller": sa.report(), "answerer": sb.report(), "wall_s": round(time.time() - t0, 1)}
        out["frame_error"] = frame_error(out["caller"], out["answerer"])
    else:
        rx = open(a.rx, "rb", buffering=0)
        tx = open(a.tx, "wb", buffering=0)
        line = StreamLine(rx, tx)
        sock = CallSocket(line, m, 0 if a.role == "caller" else 1)
        log(f"{a.role}: Modem {a.profile} ({m.rate:.0f} bit/s raw), line open")
        if a.role == "caller":
            res = caller(sock, a.budget)
        else:
            res = answerer(sock, a.budget, log)
        out = {"role": a.role, "profile": a.profile, "raw_bps": m.rate, "steps": res, "counters": sock.report(),
               "line": {"segments": line.segments, "rx_s": round(line.rx_seconds, 1), "tx_s": round(line.tx_seconds, 1),
                        "noise_floor": round(line.floor or 0, 5)},
               "wall_s": round(time.time() - t0, 1), "end": time.strftime("%Y-%m-%d %H:%M:%S")}
        sock.close()
    print(json.dumps(out, ensure_ascii=False, indent=1), flush=True)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(out, f, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
