"""Local audio loop for the SIP data call, in real time: two pyVoIP phones on 127.0.0.1, a tiny SIP relay between them
(answers REGISTER, forwards everything else to the other phone), real RTP with G.711 at 8 kHz, and the BYTE test
traffic of `tools/phone_call_test.py` (chat, .byte page, internet page through the gateway) over the modem.

Unlike `phone_call_test.py sim` this loop runs at line speed (RTP pacing, 20 ms packets), so its seconds and bit/s are
real for a G.711 line. `--codec amrwb_12k65` (any mesh.phone.codec_sim name) runs every sent burst through that speech
codec before it enters RTP: that is the mobile leg (phone -> mobile carrier -> VoIP provider) in front of the G.711 leg.

    python tools/phone_call_sip_loop.py [--codec amrwb_12k65] [--profile fsk16x16] [--budget 400] [--out result.json]

No speaker, no microphone, no network beyond 127.0.0.1.
"""
import argparse
import json
import re
import socket
import sys
import threading
import time
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import phone_call_sip as pcs  # noqa: E402
import phone_call_test as pct  # noqa: E402
from pyVoIP.VoIP import CallState, VoIPPhone  # noqa: E402

HOST = "127.0.0.1"


class Relay(threading.Thread):
    """Minimal SIP registrar/forwarder for two phones: REGISTER -> 200 OK, anything else -> the other phone."""

    def __init__(self, port, phone_ports):
        super().__init__(daemon=True)
        self.port, self.phone_ports = port, phone_ports
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind((HOST, port))
        self.s.settimeout(0.5)
        self.stop = False
        self.forwarded = 0

    @staticmethod
    def _header(txt, name):
        m = re.search(rf"(?im)^{name}:\s*(.+?)\r?$", txt)
        return m.group(1) if m else ""

    def run(self):
        while not self.stop:
            try:
                data, addr = self.s.recvfrom(65535)
            except socket.timeout:
                continue
            txt = data.decode("utf8", "replace")
            sender = addr[1]            # pyVoIP sends from the socket bound to its SIP port
            if txt.startswith("REGISTER"):
                resp = ("SIP/2.0 200 OK\r\n" + "".join(f"{h}: {self._header(txt, h)}\r\n"
                        for h in ("Via", "From", "Call-ID", "CSeq", "Contact")) +
                        f"To: {self._header(txt, 'To')};tag=relay{sender}\r\nExpires: 300\r\nContent-Length: 0\r\n\r\n")
                self.s.sendto(resp.encode(), (HOST, sender))
                continue
            others = [p for p in self.phone_ports if p != sender] or self.phone_ports
            self.s.sendto(data, (HOST, others[0]))
            self.forwarded += 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--codec", default="")
    ap.add_argument("--profile", default="fsk16x16", choices=sorted(pct.PROFILES))
    ap.add_argument("--budget", type=float, default=400.0)
    ap.add_argument("--level", type=float, default=0.8)
    ap.add_argument("--relay-port", type=int, default=5090)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    a.rtp_low, a.rtp_high = 10000, 10100
    log = lambda s: print(f"{time.strftime('%H:%M:%S')} {s}", flush=True)  # noqa: E731
    pa, pb = 5071, 5072
    relay = Relay(a.relay_port, [pa, pb])
    relay.start()
    t0 = time.time()
    res_b, got = {}, threading.Event()

    def on_call(call):
        log(f"B: Anruf von {pcs.caller_id(call)}, nehme ab")
        call.answer()
        try:
            pcs.run_call(call, "answerer", a, log, res_b)
        finally:
            got.set()

    A = VoIPPhone(HOST, a.relay_port, "caller", "x", myIP=HOST, sipPort=pa, rtpPortLow=10000, rtpPortHigh=10050)
    B = VoIPPhone(HOST, a.relay_port, "answerer", "x", myIP=HOST, callCallback=on_call, sipPort=pb,
                  rtpPortLow=10100, rtpPortHigh=10150)
    B.start()
    A.start()
    time.sleep(1.0)
    log("A dials answerer")
    call = A.call("answerer")
    t1 = time.time()
    while call.state not in (CallState.ANSWERED, CallState.ENDED) and time.time() - t1 < 20:
        time.sleep(0.1)
    out = {"loop": "sip-rtp-g711", "codec": a.codec, "profile": a.profile, "level": a.level}
    if call.state != CallState.ANSWERED:
        log(f"not answered: {call.state}")
        out["error"] = f"call state {call.state}"
    else:
        log(f"call established after {time.time() - t1:.1f} s, RTP running")
        res_a = {}
        pcs.run_call(call, "caller", a, log, res_a)
        got.wait(30)
        try:
            call.hangup()
        except Exception:  # noqa: BLE001
            pass
        out.update({"caller": res_a, "answerer": res_b, "relay_forwarded": relay.forwarded,
                    "frame_error": pct.frame_error(res_a.get("counters", {}), res_b.get("counters", {})),
                    "wall_s": round(time.time() - t0, 1)})
    time.sleep(1)
    for p in (A, B):
        try:
            p.stop()
        except Exception:  # noqa: BLE001
            pass
    relay.stop = True
    print(json.dumps(out, ensure_ascii=False, indent=1), flush=True)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(out, f, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
