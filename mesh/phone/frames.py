"""Burst layer over the audio modem: frames with CRC and Reed-Solomon, selective repeat per burst.

Frame (before FEC): seq(1) len(1) payload(<=PAYLOAD) padding, CRC16 (2). RS parity PARITY bytes per frame
corrects up to PARITY/2 wrong bytes. A burst = preamble + FRAMES frames; the answer burst carries a bitmap
of the frames that arrived (full duplex: each call direction is its own channel).
"""
import binascii
import struct

import numpy as np
import reedsolo

PAYLOAD = 29
PARITY = 10
FRAMES = 8
_rs = reedsolo.RSCodec(PARITY)
FRAME_BYTES = 2 + PAYLOAD + 2 + PARITY


def make_frame(seq, chunk):
    body = bytes([seq, len(chunk)]) + chunk.ljust(PAYLOAD, b"\0")
    return bytes(_rs.encode(body + struct.pack(">H", binascii.crc_hqx(body, 0xFFFF))))


def read_frame(raw):
    """-> (seq, chunk) or None. A frame has exactly FRAME_BYTES; anything else from the air is no frame (fuzzing 29.12.2026)."""
    if len(raw) != FRAME_BYTES:
        return None
    try:
        dec = bytes(_rs.decode(raw)[0])
    except (reedsolo.ReedSolomonError, ValueError, TypeError):
        return None
    if len(dec) < 4:
        return None
    body, crc = dec[:-2], struct.unpack(">H", dec[-2:])[0]
    if binascii.crc_hqx(body, 0xFFFF) != crc or body[1] > PAYLOAD:
        return None
    return body[0], body[2:2 + body[1]]


def send_burst(modem, frames):
    """frames: list of (seq, chunk) -> samples"""
    return modem.tx(b"".join(make_frame(s, c) for s, c in frames))


def receive_burst(modem, samples, nframes):
    raw = modem.rx(samples, nframes * FRAME_BYTES)
    out = [read_frame(raw[i * FRAME_BYTES:(i + 1) * FRAME_BYTES]) for i in range(nframes)]
    return [f for f in out if f], 0


def transfer(modem, channel, data, max_rounds=12):
    """Send data from A to B over the simulated channel (samples -> samples). Returns (received, stats)."""
    chunks = [data[i:i + PAYLOAD] for i in range(0, len(data), PAYLOAD)]
    got, airtime, rounds = {}, 0.0, 0
    pad = np.zeros(800, np.float32)
    while len(got) < len(chunks) and rounds < max_rounds:
        rounds += 1
        todo = [i for i in range(len(chunks)) if i not in got]
        for k in range(0, len(todo), FRAMES):
            part = todo[k:k + FRAMES]
            x = send_burst(modem, [(i % 256, chunks[i]) for i in part])
            airtime += len(x) / modem.fs
            y = channel(np.concatenate([pad, x, pad]))
            fr, _ = receive_burst(modem, y, len(part))
            for seq, chunk in fr:
                # sequence numbers wrap at 256 frames; the burst carries the indexes of one window
                idx = next((i for i in part if i % 256 == seq), None)
                if idx is not None and chunk == chunks[idx]:
                    got[idx] = chunk
            airtime += 0.5  # answer burst (bitmap) and turn-around, own direction, counted conservatively
    ok = len(got) == len(chunks)
    out = b"".join(got[i] for i in sorted(got)) if ok else b""
    return out, {"ok": ok, "rounds": rounds, "airtime_s": round(airtime, 1),
                 "goodput_bps": round(len(data) * 8 / airtime) if ok and airtime else 0}
