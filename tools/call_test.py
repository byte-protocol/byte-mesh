"""Real call between two devices with test nodes (own data folder and ports; the device's normal node keeps running).

No microphone, no loudspeaker: the caller's voice is a WAV file with a click every second, the callee echoes what it
hears (audio "loop"), the caller records the echo. The report has the measured delay (click round trip), the
end-to-end ping, jitter, losses, codec, profile, way and a state line per second.

Callee (answers by itself after --ring seconds):
  python tools/call_test.py answer --listen 0.0.0.0:47490 --kind wifi --name Laptop-test --minutes 10
  python tools/call_test.py answer --listen 127.0.0.1:47491 --kind bluetooth --bt-channel 24 ...
Caller:
  python tools/call_test.py call --connect 192.168.137.78:47490 --kind wifi --seconds 30 --out report.json
  python tools/call_test.py call --bt-peer AA:BB:CC:00:00:01 --bt-channel 24 --kind bluetooth --seconds 30 --out ...
"""
import argparse
import json
import os
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import bt_bridge  # noqa: E402
from mesh.call import audio as audiomod, measure  # noqa: E402
from mesh.node import Node  # noqa: E402

JOIN = "c4" * 32   # test network key: these test nodes never meet the real network
LOG = []


def log(text):
    line = f"{time.strftime('%H:%M:%S')}.{int(time.time() * 1000) % 1000:03d} {text}"
    LOG.append(line)
    print(line, flush=True)


def make_node(name, folder, listen=None, connect=None, kind="wifi"):
    c = {"name": name, "data_dir": os.path.join(folder, "data"), "join_key": JOIN, "token": "call-test",
         "app_port": 0, "price": 0, "listen": [], "connect": [],
         "nearby": {"interval": 5, "allowed": ["wifi", "lan", "bluetooth", "esp32", "radio"]}}
    if listen:
        h, p = listen.rsplit(":", 1)
        c["listen"].append({"host": h, "port": int(p), "kind": kind})
    if connect:
        h, p = connect.rsplit(":", 1)
        c["connect"].append({"host": h, "port": int(p), "kind": kind})
    p = os.path.join(folder, "config.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(c, f)
    n = Node(p)
    ev = n.event

    def event(type_, text, **kw):
        if type_ in ("call", "connected", "disconnected", "refused", "error", "listen"):
            log(f"[{name}] {type_}: {text}")
        return ev(type_, text, **kw)
    n.event = event
    n.online = True
    orig = n.calls.on_message
    seen = {}

    def on_message(l, header, raw):   # protocol log: every signalling message, voice frames counted
        t = header.get("type")
        if t == "call_med":
            seen[t] = seen.get(t, 0) + 1
            if seen[t] in (1, 10, 100, 1000):
                log(f"[{name}] <- call_med #{seen[t]} over {l.kind} ({len(raw)} B, encrypted)")
        else:
            log(f"[{name}] <- {t} over {l.kind} from {l.peer.get('name')} ({len(raw) or len(header.get('box', ''))} B)")
        return orig(l, header, raw)
    n.calls.on_message = on_message
    if os.environ.get("BYTE_CALL_NO_BULK"):   # debugging: no 48 kB throughput probe on the link (ping only)
        n._measure = lambda l: None
    if os.environ.get("BYTE_CALL_TRACE"):   # every frame type with its arrival time (debugging a way)
        om = n._message

        def message(l, header, raw):
            if not str(header.get("type", "")).startswith("call_"):
                log(f"[{name}] <- {header.get('type')} over {l.kind} ({len(raw)} B, link in {l.bytes_in} B)")
            return om(l, header, raw)
        n._message = message
    return n


def bt_forward(peer, channel, port):
    """127.0.0.1:port -> RFCOMM channel of the peer (one connection at a time, like mesh.bt_bridge dial)."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(2)

    def run():
        while True:
            c, _ = s.accept()
            r = None
            for attempt in range(3):
                r = bt_bridge.rfcomm()
                try:
                    r.settimeout(40)
                    r.connect((peer, channel))
                    r.settimeout(None)
                    break
                except OSError as e:
                    log(f"bluetooth: RFCOMM to {peer} channel {channel} failed: {e}")
                    r.close()   # Windows allows one RFCOMM socket per peer and channel: never leave one behind
                    r = None
                    time.sleep(2)
            if r is None:
                c.close()
                continue
            log(f"bluetooth: RFCOMM to {peer} channel {channel} open")
            threading.Thread(target=bt_bridge.pipe, args=(c, r), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()


def answer(a):
    folder = a.folder or tempfile.mkdtemp(prefix="byte-call-answer-")
    os.makedirs(folder, exist_ok=True)
    n = make_node(a.name, folder, listen=a.listen, kind=a.kind)
    bt_to = None
    if a.bt_channel:   # links that come in over RFCOMM get their own listener of kind "bluetooth"
        bt_to = f"127.0.0.1:{int(a.listen.rsplit(':', 1)[1]) + 1}"
        n.cfg["listen"].append({"host": "127.0.0.1", "port": int(bt_to.rsplit(":", 1)[1]), "kind": "bluetooth"})
    n.calls.audio_factory = lambda role: audiomod.LoopAudio()
    n.start()
    if a.bt_channel:
        threading.Thread(target=bt_bridge.serve, args=(a.bt_channel, bt_to, log),
                         daemon=True).start()
    log(f"answer: node {n.signing_key.id[:12]} ready, codecs {n.calls.state()['codecs']} ({n.calls.state()['opus']})")
    end = time.time() + a.minutes * 60
    while time.time() < end:
        c = n.calls.call
        if c and c.state == "incoming" and time.time() - c.created >= a.ring:
            n.calls.accept()
        time.sleep(0.2)
    log("answer: time is up")


def call(a):
    folder = a.folder or tempfile.mkdtemp(prefix="byte-call-")
    os.makedirs(folder, exist_ok=True)
    src, rec = os.path.join(folder, "source.wav"), os.path.join(folder, "echo.wav")
    measure.make(src, a.seconds + 5)
    connect = a.connect
    if a.bt_peer:
        port = 47495
        bt_forward(a.bt_peer, a.bt_channel, port)
        connect = f"127.0.0.1:{port}"
    n = make_node(a.name, folder, connect=connect, kind=a.kind)
    n.calls.audio_factory = lambda role: audiomod.FileAudio(src, rec)
    n.start()
    t0 = time.time()
    while time.time() - t0 < 150 and not n.calls.peers():   # an RFCOMM connect can take a few tries
        time.sleep(0.2)
    peers = n.calls.peers()
    if not peers:
        log("call: no device to call")
        return 2
    peer = peers[0]
    log(f"call: link up after {time.time() - t0:.1f} s, calling {peer['name']} over {peer['way']}")
    t_dial = time.time()
    n.calls.start(peer["id"])
    t_ring = t_active = None
    while time.time() - t_dial < 60:
        s = n.calls.call
        if s and s.state == "ringing" and not t_ring:
            t_ring = time.time()
        if s and s.state == "active":
            t_active = time.time()
            break
        if not s:
            break
        time.sleep(0.02)
    if not t_active:
        log(f"call: not answered ({n.calls.state()})")
        return 3
    log(f"call: ringing after {(t_ring - t_dial) * 1000:.0f} ms, active after {(t_active - t_dial) * 1000:.0f} ms")
    lines = []
    for i in range(a.seconds):
        time.sleep(1)
        st = n.calls.state()["call"]
        if not st:
            break
        lines.append({"t": i + 1, "way": st["way"], "rtt_ms": st["rtt_ms"], "delay_ms": st["delay_ms"],
                      "profile": st["profile"], "jitter": st["jitter"], "sent_bytes": st["sent_bytes"],
                      "received_bytes": st["received_bytes"]})
        log(f"call: {i + 1:3d} s way {st['way']} rtt {st['rtt_ms']} ms jitter {st['jitter']['jitter_ms']} ms "
            f"buffer {st['jitter']['buffer_ms']} ms lost {st['jitter']['lost']} profile {st['profile']} codec {st['codec']}")
    final = n.calls.state()["call"]
    n.calls.mute(True)
    time.sleep(0.5)
    n.calls.hangup()
    time.sleep(1)
    d = measure.delays(src, rec)
    rtts = sorted(x["rtt_ms"] for x in lines if x["rtt_ms"] is not None)
    rep = {"from": a.name, "to": peer["name"], "kind": a.kind, "way": final["way"] if final else None,
           "codec": final["codec"] if final else None, "profile": final["profile"] if final else None,
           "ring_ms": round((t_ring - t_dial) * 1000), "setup_ms": round((t_active - t_dial) * 1000),
           "rtt_median_ms": rtts[len(rtts) // 2] if rtts else None,
           "mouth_to_ear": {"round_trip_ms": d, **measure.summary(d)},
           "final": final, "per_second": lines, "log": LOG, "recording": rec, "source": src}
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(rep, f, indent=1, ensure_ascii=False)
    log(f"call: done. mouth-to-ear round trip {measure.summary(d)}, ping median {rep['rtt_median_ms']} ms")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["answer", "call"])
    ap.add_argument("--name", default=socket.gethostname() + "-test")
    ap.add_argument("--listen")
    ap.add_argument("--connect")
    ap.add_argument("--kind", default="wifi")
    ap.add_argument("--bt-channel", type=int, default=0)
    ap.add_argument("--bt-peer")
    ap.add_argument("--minutes", type=float, default=10)
    ap.add_argument("--ring", type=float, default=2)
    ap.add_argument("--seconds", type=int, default=30)
    ap.add_argument("--folder")
    ap.add_argument("--out")
    a = ap.parse_args()
    sys.exit(answer(a) if a.mode == "answer" else call(a))


if __name__ == "__main__":
    main()
