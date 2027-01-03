"""ESP32 as a route for node links: the same TCP link stream as Wi-Fi, carried as frames through a BYTE ESP32.

The ESP32 (byte/esp32 firmware) opens its own hotspot "BYTE-Mesh-<id4>" with TCP 8481 and relays frames:
  device side:  TCP client of 192.168.71.1:8481, sends `{"frame": "..."}` lines, receives `{"frame": "..."}` lines
  PC side:      USB cable (serial 115200), `{"cmd":"send","data":"..."}` out, `{"cmd":"frames"}` in (inbox of 16 frames)
No router and no internet are needed. A frame holds at most 1024 characters, so the byte stream is cut into chunks
(base64, CHUNK bytes each) with sequence numbers and a cumulative ack; at most WINDOW frames are unacked, so the
16-frame inbox never overflows; anything not acked after RTO seconds is sent again (go back N).

Frame text: "BX1|<session>|<type>|<seq>|<ack>|<base64>"; type O = open, D = data, C = close (all three sequenced),
A = ack only. One link at a time per bridge.

Both sides run unchanged node code: the node sees a plain TCP stream with the link kind "radio" (the "esp32" way in
mesh.nearby.WAYS), so the owner's ESP32 switch (Ways to connect) decides.

  python -m mesh.esp32_bridge pc     --serial COM24 --to 127.0.0.1:8489          (link from the device -> own node)
  python -m mesh.esp32_bridge device --esp 192.168.71.1:8481 --listen 127.0.0.1:8491 --api http://127.0.0.1:8480/api --token T
  (each side takes either --to (wait for the peer's link) or --listen (local node dials out through the ESP32))
"""
import argparse
import base64
import json
import os
import socket
import threading
import time
import urllib.request

TAG = "BX1"
CHUNK = 700          # raw bytes per frame: 936 base64 characters + header stays under the 1024 of the firmware
WINDOW = 8           # unacked frames in flight (the ESP32 inbox keeps 16, the PC fetches them)
RTO = 2.5            # seconds without ack -> send the unacked frames again
ACK_DELAY = 0.15     # a pure ack waits this long for data to ride on
GIVE_UP = 60         # seconds without any ack -> the link is gone
MAX_BUFFER = 1 << 20  # local bytes waiting for the radio; the reader pauses above this


def encode(sid, typ, seq, ack, data=b""):
    return f"{TAG}|{sid}|{typ}|{seq}|{ack}|{base64.b64encode(data).decode()}"


def decode(text):
    p = text.split("|")
    if len(p) != 6 or p[0] != TAG:
        return None
    try:
        return p[1], p[2], int(p[3]), int(p[4]), base64.b64decode(p[5])
    except ValueError:
        return None


# ---------- carriers: how frames reach the ESP32 ----------

class SerialCarrier:
    """PC side: the ESP32 on the USB cable. `port` is a pyserial port (or anything with write/readline)."""

    def __init__(self, port):
        self.port = port
        self.sent = self.got = 0

    @classmethod
    def open(cls, name):
        import serial
        s = serial.Serial()
        s.port, s.baudrate, s.timeout, s.dtr, s.rts = name, 115200, 0.2, False, False   # no reset of the board
        s.open()
        return cls(s)

    def _ask(self, cmd):
        self.port.write((json.dumps(cmd, separators=(",", ":")) + "\n").encode())
        end = time.time() + 3
        while time.time() < end:
            ln = self.port.readline().decode("utf-8", "replace").strip()
            if ln.startswith("{"):
                try:
                    return json.loads(ln)
                except ValueError:
                    continue
        return {}

    def send(self, text):
        ok = self._ask({"cmd": "send", "data": text}).get("ok", False)
        self.sent += ok
        return ok

    def recv(self):
        out = [f["data"] for f in self._ask({"cmd": "frames"}).get("frames", []) if f.get("way") == "wifi_ap"]
        self.got += len(out)
        return out

    def close(self):
        self.port.close()


class TcpCarrier:
    """Device side: TCP client of the ESP32 hotspot (reconnects on its own)."""

    def __init__(self, host, port):
        self.addr = (host, int(port))
        self.s, self.buf = None, b""
        self.sent = self.got = 0

    def _sock(self):
        if self.s is None:
            self.s = socket.create_connection(self.addr, timeout=8)
            self.s.settimeout(0.05)
        return self.s

    def _drop(self):
        if self.s:
            try:
                self.s.close()
            except OSError:
                pass
        self.s, self.buf = None, b""

    def send(self, text):
        try:
            self._sock().sendall((json.dumps({"frame": text}) + "\n").encode())
            self.sent += 1
            return True
        except OSError:
            self._drop()
            return False

    def recv(self):
        out = []
        try:
            s = self._sock()
            while True:
                d = s.recv(65536)
                if not d:
                    self._drop()
                    break
                self.buf += d
        except socket.timeout:
            pass
        except OSError:
            self._drop()
        while b"\n" in self.buf:
            ln, self.buf = self.buf.split(b"\n", 1)
            try:
                v = json.loads(ln)
            except ValueError:
                continue
            if isinstance(v, dict) and isinstance(v.get("frame"), str):   # replies to commands carry no "frame"
                out.append(v["frame"])
        self.got += len(out)
        return out

    def close(self):
        self._drop()


# ---------- the reliable stream over the frames ----------

class Bridge:
    """Carries one local TCP stream at a time over a carrier.

    to=(host, port):   when the peer opens a link, connect to this local address (the own node's "radio" listener)
    listen=(host, port): accept local connections (the own node dials) and open a link to the peer
    """

    def __init__(self, carrier, to=None, listen=None, log=print, poll=0.02):
        self.c, self.to, self.log, self.poll = carrier, to, log, poll
        self.running = True
        self.lock = threading.Lock()
        self.stats = {"frames_out": 0, "frames_in": 0, "resent": 0, "bytes_out": 0, "bytes_in": 0, "links": 0}
        self._reset()
        self.srv = None
        if listen:
            self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.srv.bind(listen)
            self.srv.listen(4)
            self.listen = self.srv.getsockname()
            threading.Thread(target=self._accept, daemon=True).start()

    def _reset(self):
        self.sid = None
        self.local = None
        self.out_seq = 0           # next sequence number to give out
        self.unacked = []          # [(seq, text, sent_at)]
        self.in_next = 0           # next sequence number expected from the peer
        self.ack_due = None
        self.pending = bytearray()  # local bytes not yet framed
        self.local_eof = False
        self.closing = False       # our C is queued
        self.last_ack = time.time()

    # local side
    def _accept(self):
        while self.running:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with self.lock:
                if self.local is not None:
                    c.close()       # one link at a time
                    continue
                self._reset()
                self.sid = os.urandom(4).hex()
                self._start_local(c)
                self._queue("O", b"")
            self.log(f"esp32: local link opened, session {self.sid}")

    def _start_local(self, sock):
        self.local = sock
        self.stats["links"] += 1
        threading.Thread(target=self._read_local, args=(sock,), daemon=True).start()

    def _read_local(self, sock):
        while self.running:
            with self.lock:
                full = len(self.pending) > MAX_BUFFER
            if full:
                time.sleep(0.05)
                continue
            try:
                d = sock.recv(16384)
            except socket.timeout:
                continue
            except OSError:
                d = b""
            with self.lock:
                if sock is not self.local:
                    return
                if not d:
                    self.local_eof = True
                    return
                self.pending += d

    def _queue(self, typ, data):
        seq = self.out_seq
        self.out_seq += 1
        self.unacked.append([seq, typ, data, 0.0])

    # radio side
    def _frame(self, typ, seq, data=b""):
        return encode(self.sid, typ, seq, self.in_next, data)

    def _handle(self, text):
        f = decode(text)
        if not f:
            return
        sid, typ, seq, ack, data = f
        self.stats["frames_in"] += 1
        if typ == "O" and sid != self.sid and seq == 0:
            if self.local is not None:
                self._close_local()
            self._reset()
            self.sid = sid
            if self.to:
                try:
                    s = socket.create_connection(self.to, timeout=6)
                    s.settimeout(None)   # a quiet node is no closed node (hardware run 11.12.: 6 s timeout cut the link)
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self._start_local(s)
                except OSError as e:
                    self.log(f"esp32: own node not reachable ({e})")
                    self.closing = True
                    self._queue("C", b"")
            self.log(f"esp32: link from the peer, session {sid}")
        if sid != self.sid:
            if typ == "C" and self.c.send(encode(sid, "A", -1, seq + 1)):   # our ack of an ended link got lost
                self.stats["frames_out"] += 1
            return
        if any(u[0] < ack for u in self.unacked):
            self.last_ack = time.time()
        self.unacked = [u for u in self.unacked if u[0] >= ack]
        if typ == "A":
            return
        self.ack_due = self.ack_due or time.time()
        if seq != self.in_next:
            return                   # duplicate or gap: the ack tells the peer where to go on
        self.in_next += 1
        if typ == "D" and self.local is not None:
            try:
                self.local.sendall(data)
                self.stats["bytes_in"] += len(data)
            except OSError:
                self.local_eof = True
        elif typ == "C":
            self.ack_due = 0         # ack at once, then end the link
            self._send_ack()
            self.log(f"esp32: peer closed session {self.sid}")
            self._close_local()
            self._reset()

    def _close_local(self):
        if self.local is not None:
            try:
                self.local.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.local.close()
        self.local = None

    def _send_ack(self):
        if self.sid is not None and self.c.send(encode(self.sid, "A", -1, self.in_next)):
            self.stats["frames_out"] += 1
        self.ack_due = None

    def step(self):
        """One round: fetch frames, frame new local bytes, send/resend what the window allows."""
        for t in self.c.recv():
            with self.lock:
                self._handle(t)
        with self.lock:
            if self.sid is None:
                return
            while self.pending and len(self.unacked) < WINDOW and not self.closing:
                chunk = bytes(self.pending[:CHUNK])
                del self.pending[:CHUNK]
                self._queue("D", chunk)
                self.stats["bytes_out"] += len(chunk)
            if self.local_eof and not self.pending and not self.closing:
                self.closing = True
                self._queue("C", b"")
            now = time.time()
            if self.unacked and self.unacked[0][3] and now - self.unacked[0][3] > RTO:
                for u in self.unacked:   # go back N
                    if u[3]:
                        u[3] = 0.0
                        self.stats["resent"] += 1
            sent_any = False
            for u in self.unacked[:WINDOW]:
                if not u[3]:
                    if self.c.send(encode(self.sid, u[1], u[0], self.in_next, u[2])):
                        u[3] = now
                        self.stats["frames_out"] += 1
                        sent_any = True
            if sent_any:
                self.ack_due = None
            elif self.ack_due is not None and now - self.ack_due > ACK_DELAY:
                self._send_ack()
            if self.unacked and now - self.last_ack > GIVE_UP:
                self.log(f"esp32: session {self.sid} gave up (no ack for {GIVE_UP} s)")
                self._close_local()
                self._reset()
                return
            if self.closing and not self.unacked:
                self.log(f"esp32: session {self.sid} closed")
                self._close_local()
                self._reset()

    def run(self, seconds=None):
        end = time.time() + seconds if seconds else None
        while self.running and (end is None or time.time() < end):
            try:
                self.step()
            except Exception:
                if not self.running:   # the carrier was closed while a round ran (stop): end quietly
                    return
                raise
            time.sleep(self.poll)

    def stop(self):
        self.running = False
        if self.srv:
            self.srv.close()
        with self.lock:
            self._close_local()


def report(api, token, ok, name, listen):
    host, port = listen
    found = [{"name": name, "host": host, "port": int(port)}] if ok else []
    rq = urllib.request.Request(api.rstrip("/") + "/nearby/report", method="POST",
                                data=json.dumps({"way": "esp32", "present": True, "state": "ready", "found": found}).encode(),
                                headers={"Content-Type": "application/json", "X-Byte-Token": token})
    urllib.request.urlopen(rq, timeout=5).read()


def _addr(t):
    if not t:
        return None
    h, p = t.rsplit(":", 1)
    return h, int(p)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="side", required=True)
    a = sub.add_parser("pc", help="the PC with the ESP32 on the USB cable")
    a.add_argument("--serial", default="COM24")
    b = sub.add_parser("device", help="a device in the ESP32 hotspot")
    b.add_argument("--esp", default="192.168.71.1:8481")
    for x in (a, b):
        x.add_argument("--to", help="own node's listener (kind radio) for links from the peer")
        x.add_argument("--listen", help="local port the own node dials to reach the peer")
        x.add_argument("--api")
        x.add_argument("--token")
        x.add_argument("--name", default="ESP32 peer")
        x.add_argument("--seconds", type=float, help="stop after this long (tests)")
    o = p.parse_args(argv)
    log = lambda t: print(time.strftime("%H:%M:%S"), t, flush=True)   # noqa: E731
    car = SerialCarrier.open(o.serial) if o.side == "pc" else TcpCarrier(*_addr(o.esp))
    br = Bridge(car, to=_addr(o.to), listen=_addr(o.listen), log=log)
    if o.api and br.srv:
        def tell():
            while br.running:
                try:
                    report(o.api, o.token, True, o.name, br.listen)
                except OSError as e:
                    log(f"esp32: own node not reachable ({e})")
                time.sleep(5)
        threading.Thread(target=tell, daemon=True).start()
    try:
        br.run(o.seconds)
    finally:
        br.stop()
        car.close()
        log(f"esp32: stats {json.dumps(br.stats)}")


if __name__ == "__main__":
    main()
