"""Mouth-to-ear delay of a BYTE call without microphone or loudspeaker.

The caller's "microphone" is a WAV file: a quiet tone with a short click every second. The callee echoes everything it
hears (audio "loop"). The caller records what comes back. Click in the source at t, click in the recording at t + d:
d is the round trip through encoder, both jitter buffers and both directions of the way; one way is about d / 2.

python -m mesh.call.measure make SOURCE.wav [SECONDS]
python -m mesh.call.measure delays SOURCE.wav RECORDING.wav
"""
import array
import json
import math
import sys
import wave

from .codec import RATE

CLICK_EVERY = RATE          # one click per second
CLICK_LEN = 160             # 10 ms


def make(path, seconds=20):
    a = array.array("h")
    for i in range(int(seconds * RATE)):
        x = 1500 * math.sin(2 * math.pi * 300 * i / RATE)
        if i % CLICK_EVERY < CLICK_LEN:   # click: loud 2 kHz burst
            x = 20000 * math.sin(2 * math.pi * 2000 * i / RATE)
        a.append(int(x))
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(RATE)
        w.writeframes(a.tobytes())


def _read(path):
    with wave.open(path, "rb") as w:
        a = array.array("h")
        a.frombytes(w.readframes(w.getnframes()))
    return a


def onsets(a, threshold=9000, gap=RATE // 2):
    """Sample positions where a click starts (loud after a quiet stretch)."""
    out, last = [], -gap
    for i in range(len(a)):   # every sample: the 2 kHz click repeats every 8 samples
        if abs(a[i]) > threshold and i - last >= gap:
            out.append(i)
            last = i
        elif abs(a[i]) > threshold:
            last = i
    return out


def delays(source, recording):
    """Round-trip delays in ms, one per click that came back (click k of the recording matched to the nearest
    earlier source click)."""
    src, rec = onsets(_read(source)), onsets(_read(recording))
    out = []
    for r in rec:
        before = [s for s in src if s <= r]
        if before:
            d = (r - before[-1]) * 1000 / RATE
            out.append(round(d, 1))
    return out


def summary(ms):
    if not ms:
        return {"clicks": 0}
    s = sorted(ms)
    return {"clicks": len(s), "min_ms": s[0], "median_ms": s[len(s) // 2], "max_ms": s[-1],
            "one_way_median_ms": round(s[len(s) // 2] / 2, 1)}


if __name__ == "__main__":
    if sys.argv[1] == "make":
        make(sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 20)
    else:
        d = delays(sys.argv[2], sys.argv[3])
        print(json.dumps({"delays_ms": d, **summary(d)}, indent=1))
