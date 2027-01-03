"""The audio side of a REAL phone call for mesh.phone.stream.PhoneSocket.

A real call is a continuous PCM stream in both directions (s16le mono, 8 kHz), not a queue of whole bursts like SimLine.
`StreamLine` cuts the incoming stream into bursts by energy (start above the noise floor, end after HANG_MS of quiet) and
writes outgoing bursts into the playback stream. Where the PCM comes from is up to the caller: on the Phone B (AssistantOS) two
FIFOs of tools/phone_b_linux/anruf_ton (MTK audio HAL, call downlink / uplink), on Linux with a phone over Bluetooth
hands-free `pw-cat --record/--playback` on the bluez nodes. Nothing here opens a speaker or a microphone.

`CallSocket` is a PhoneSocket that
- marks the frames of each side (seq bit 7: 0 = caller, 1 = answerer) and ignores its own frames, so an echo of our own
  burst coming back over the network can never be taken for data of the other side;
- counts what the error rate needs: data frames sent (with repeats) against unique chunks, bursts and frames received,
  bytes corrected by Reed-Solomon in the frames that arrived.
"""
import collections
import queue
import struct
import threading
import time

import numpy as np
import reedsolo

from . import frames
from .stream import PhoneSocket, WINDOW


class StreamLine:
    def __init__(self, rx, tx, fs=8000, level=0.35, min_level=0.008, hang_ms=300, max_s=30.0, gap_ms=500):
        self.rx, self.tx, self.fs, self.level = rx, tx, fs, level
        self.gap = np.zeros(int(fs * gap_ms / 1000), np.float32)   # quiet after each burst: the far end cuts there
        self.min_level, self.hang = min_level, max(1, hang_ms // 10)
        self.max_blocks = int(max_s * 100)
        self.q = queue.Queue()
        self.lock = threading.Lock()
        self.segments = 0
        self.tx_seconds = self.rx_seconds = 0.0
        self.floor = None
        self.closed = False
        threading.Thread(target=self._reader, daemon=True).start()

    def send(self, x):
        x = np.concatenate([np.asarray(x, np.float32), self.gap])
        pcm = (np.clip(x * self.level, -1, 1) * 32767).astype("<i2").tobytes()
        with self.lock:
            self.tx.write(pcm)
            self.tx.flush()
        self.tx_seconds += len(x) / self.fs

    def recv(self, timeout):
        try:
            return self.q.get(timeout=timeout)
        except queue.Empty:
            return None

    def _reader(self):
        n = self.fs // 100                      # 10 ms blocks
        pre = collections.deque(maxlen=6)       # 60 ms before the start
        seg, quiet = None, 0
        while not self.closed:
            b = self.rx.read(n * 2)
            if not b or len(b) < 2:
                break
            x = np.frombuffer(b[:len(b) // 2 * 2], "<i2").astype(np.float32) / 32768
            self.rx_seconds += len(x) / self.fs
            r = float(np.sqrt(np.mean(x * x)))
            if self.floor is None:
                self.floor = r
            thr = max(self.min_level, self.floor * 5)
            if seg is None:
                if r > thr:
                    seg, quiet = list(pre) + [x], 0
                else:
                    self.floor = 0.97 * self.floor + 0.03 * r
                    pre.append(x)
                continue
            seg.append(x)
            quiet = quiet + 1 if r <= thr else 0
            if quiet >= self.hang or len(seg) >= self.max_blocks:
                if len(seg) - quiet >= 10:      # at least 100 ms of signal
                    self.segments += 1
                    self.q.put(np.concatenate(seg))
                seg = None
                pre.clear()
        self.closed = True


class CallSocket(PhoneSocket):
    def __init__(self, line, modem, side, ack_timeout=8.0):
        self.side = side                        # 0 = caller, 1 = answerer
        self.st = collections.Counter()
        self.t_first_rx = None
        super().__init__(line, modem, ack_timeout)

    def _send(self, fr):
        data = sum(1 for _, c in fr if c[:1] == b"\x00")
        self.st["data_frames_sent"] += data
        self.st["ack_frames_sent"] += len(fr) - data
        self.st["bursts_sent"] += 1
        super()._send([((s & 0x7F) | (self.side << 7), c) for s, c in fr])

    def _decode(self, x):
        raw = self.modem.rx(np.concatenate([x, np.zeros(int(self.modem.fs * 2), np.float32)]), frames.FRAMES * frames.FRAME_BYTES)
        out = []
        for i in range(frames.FRAMES):
            r = raw[i * frames.FRAME_BYTES:(i + 1) * frames.FRAME_BYTES]
            try:
                dec, _, errata = frames._rs.decode(r)
            except reedsolo.ReedSolomonError:
                continue
            f = frames.read_frame(r)
            if f is None:
                continue
            out.append((f, len(errata)))
        return out

    def _rx_loop(self):
        while not self.closed:
            x = self.line.recv(1.0)
            if x is None:
                continue
            self.st["segments_rx"] += 1
            got = self._decode(x)
            own = [g for g in got if g[0][0] >> 7 == self.side]
            got = [g for g in got if g[0][0] >> 7 != self.side]
            self.st["own_echo_frames"] += len(own)
            if got:
                self.st["bursts_rx_ok"] += 1
                self.t_first_rx = self.t_first_rx or time.time()
            with self.cv:
                for (seq, c), corrected in got:
                    self.st["frames_rx_ok"] += 1
                    self.st["bytes_rx_ok"] += frames.FRAME_BYTES
                    self.st["bytes_corrected"] += corrected
                    if c[:1] == b"\x00" and len(c) >= 5:
                        i = struct.unpack(">I", c[1:5])[0]
                        if i >= self.rx_next and i not in self.rx_parts:
                            self.rx_parts[i] = c[5:]
                        else:
                            self.st["duplicate_frames_rx"] += 1
                        self._need_ack = True
                    elif c[:1] == b"\x01" and len(c) >= 7:
                        nxt, bits = struct.unpack(">IH", c[1:7])
                        self.acked.update(range(0, nxt))
                        self.acked.update(nxt + 1 + k for k in range(WINDOW) if bits >> k & 1)
                        while self.base in self.acked:
                            self.base += 1
                while self.rx_next in self.rx_parts:
                    d = self.rx_parts.pop(self.rx_next)
                    self.inbuf += d
                    self.bytes_in += len(d)
                    self.rx_next += 1
                self.cv.notify_all()

    def report(self):
        s = dict(self.st)
        s["unique_chunks_sent"] = len(self.chunks)
        s["chunks_acked"] = self.base
        sent = s.get("data_frames_sent", 0)
        # frame loss after FEC in our sending direction: share of data frames that had to be sent again
        s["frame_loss_tx"] = round(1 - len(self.chunks) / sent, 3) if sent else None
        ok = s.get("bytes_rx_ok", 0)
        # byte error rate before FEC, only over frames that could be decoded (lost frames are in frame_loss_tx of the other side)
        s["byte_error_rate_rx"] = round(s.get("bytes_corrected", 0) / ok, 4) if ok else None
        s["airtime_tx_s"] = round(self.airtime, 1)
        return s
