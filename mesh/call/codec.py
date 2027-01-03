"""Voice codecs for BYTE calls: Opus (libopus through ctypes, when the device has it) and IMA ADPCM (pure Python, always).

Everything inside a call is 16 kHz mono, 16-bit PCM, in steps of 20 ms (320 samples). A packet carries 20, 40 or 60 ms.
Both ends announce what they can; the callee picks the first codec both have (Opus before ADPCM).

Profiles (picked by the sender from the slowest hop of the current way, see profile_for):
  wide  Opus 24 kbit/s, 20 ms packets   | ADPCM 16 kHz (64 kbit/s)
  mid   Opus 16 kbit/s, 40 ms packets   | ADPCM  8 kHz (32 kbit/s)
  low   Opus  8 kbit/s, 60 ms packets   | ADPCM  8 kHz (32 kbit/s, too much for the slowest ways: warned)
"""
import array
import ctypes
import ctypes.util
import os
import sys
import threading

RATE = 16000
STEP = 320                 # samples per 20 ms
STEP_MS = 20

PROFILES = {
    "wide": {"opus_bps": 24000, "packet_ms": 20, "adpcm_rate": 16000},
    "mid": {"opus_bps": 16000, "packet_ms": 40, "adpcm_rate": 8000},
    "low": {"opus_bps": 8000, "packet_ms": 60, "adpcm_rate": 8000},
}
# Codec numbers in the first byte of every voice frame
OPUS, ADPCM16, ADPCM8 = 1, 2, 3


def profile_for(kbit, kinds=()):
    """Profile from the measured throughput (kbit/s) of the slowest hop and the kinds of the hops on the way.
    A way with Bluetooth, radio or ESP32 on it gets at most "mid" (low bit rate, fewer packets); unknown speed counts as fast."""
    kinds = (kinds,) if isinstance(kinds, str) else (kinds or ())
    if kbit is not None and kbit < 96:
        p = "low"
    elif kbit is not None and kbit < 384:
        p = "mid"
    else:
        p = "wide"
    if any(k in ("bluetooth", "radio", "esp32") for k in kinds) and p == "wide":
        p = "mid"
    return p


# ---------- Opus through ctypes ----------
_OPUS_PATHS = [
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "opus.dll"),   # shipped next to the code (installer)
    r"C:\Program Files\Wireshark\opus.dll",                                  # present on many Windows PCs
    "libopus.so.0", "libopus.so", "libopus.0.dylib",
]
_lib = None
_lib_tried = False
# One lock for every libopus call: some builds (the Wireshark DLL on Windows) keep scratch memory global, two calls at the
# same time (encoder in the sender thread, decoder in the player) crashed with an internal assertion. A call takes < 1 ms.
_opus_lock = threading.Lock()


def _load():
    global _lib, _lib_tried
    if _lib_tried:
        return _lib
    _lib_tried = True
    names = [os.environ.get("BYTE_OPUS", "")] + [ctypes.util.find_library("opus") or ""] + _OPUS_PATHS
    for n in [n for n in names if n]:
        try:
            lib = ctypes.CDLL(n)
            lib.opus_encoder_create.restype = ctypes.c_void_p
            lib.opus_encoder_create.argtypes = [ctypes.c_int32, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
            lib.opus_decoder_create.restype = ctypes.c_void_p
            lib.opus_decoder_create.argtypes = [ctypes.c_int32, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
            lib.opus_encode.restype = ctypes.c_int32
            lib.opus_encode.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int32]
            lib.opus_decode.restype = ctypes.c_int
            lib.opus_decode.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int32, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
            lib.opus_encoder_destroy.argtypes = [ctypes.c_void_p]
            lib.opus_decoder_destroy.argtypes = [ctypes.c_void_p]
            lib.opus_get_version_string.restype = ctypes.c_char_p
            _lib = lib
            return lib
        except (OSError, AttributeError):
            continue
    return None


def opus_version():
    lib = _load()
    return lib.opus_get_version_string().decode() if lib else None


def available():
    """Codec names this device can use, best first."""
    return (["opus"] if _load() else []) + ["adpcm"]


def choose(offered):
    for c in available():
        if c in (offered or []):
            return c
    return None


class OpusEncoder:
    def __init__(self):
        lib = _load()
        err = ctypes.c_int(0)
        self.lib, self.st = lib, lib.opus_encoder_create(RATE, 1, 2048, ctypes.byref(err))   # 2048 = OPUS_APPLICATION_VOIP
        if err.value or not self.st:
            raise RuntimeError(f"opus encoder: error {err.value}")
        self._ctl(4012, 1)    # OPUS_SET_INBAND_FEC
        self._ctl(4014, 10)   # OPUS_SET_PACKET_LOSS_PERC
        self.bps = None

    def _ctl(self, req, val):
        with _opus_lock:
            self.lib.opus_encoder_ctl(ctypes.c_void_p(self.st), ctypes.c_int(req), ctypes.c_int(val))

    def encode(self, pcm, profile):
        p = PROFILES[profile]
        if self.bps != p["opus_bps"]:
            self._ctl(4002, p["opus_bps"])   # OPUS_SET_BITRATE
            self.bps = p["opus_bps"]
        out = ctypes.create_string_buffer(1500)
        with _opus_lock:
            n = self.lib.opus_encode(self.st, pcm, len(pcm) // 2, out, 1500)
        if n < 0:
            raise RuntimeError(f"opus encode: error {n}")
        return bytes([OPUS]) + out.raw[:n]

    def close(self):
        if self.st:
            self.lib.opus_encoder_destroy(self.st)
            self.st = None


class OpusDecoder:
    def __init__(self):
        lib = _load()
        err = ctypes.c_int(0)
        self.lib, self.st = lib, lib.opus_decoder_create(RATE, 1, ctypes.byref(err))
        if err.value or not self.st:
            raise RuntimeError(f"opus decoder: error {err.value}")

    def decode(self, data, samples):
        """data None = packet lost: Opus fills the gap (packet loss concealment)."""
        out = ctypes.create_string_buffer(samples * 2)
        with _opus_lock:
            n = self.lib.opus_decode(self.st, data, len(data) if data else 0, out, samples, 0)
        if n < 0:
            return b"\0" * (samples * 2)
        return out.raw[:n * 2]

    def close(self):
        if self.st:
            self.lib.opus_decoder_destroy(self.st)
            self.st = None


# ---------- IMA ADPCM (4 bit per sample), pure Python ----------
_STEPS = [7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97,
          107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
          876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428,
          4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350,
          22385, 24623, 27086, 29794, 32767]
_INDEX = [-1, -1, -1, -1, 2, 4, 6, 8]


def _samples(pcm):
    a = array.array("h")
    a.frombytes(pcm)
    if sys.byteorder != "little":
        a.byteswap()
    return a


def _pcm(a):
    if sys.byteorder != "little":
        a = array.array("h", a)
        a.byteswap()
    return a.tobytes()


class AdpcmEncoder:
    """Every packet starts fresh (predictor + index in the packet): a lost packet does not spoil the next ones."""

    def encode(self, pcm, profile):
        rate = PROFILES[profile]["adpcm_rate"]
        s = _samples(pcm)
        if rate == 8000:   # 16 -> 8 kHz: mean of two neighbours (a simple low-pass)
            s = array.array("h", [(s[i] + s[i + 1]) // 2 for i in range(0, len(s) - 1, 2)])
        pred, idx = (s[0] if s else 0), 0
        head = bytes([ADPCM16 if rate == 16000 else ADPCM8]) + int(pred).to_bytes(2, "little", signed=True) + bytes([idx])
        out = bytearray()
        nib = None
        for x in s:
            step = _STEPS[idx]
            diff = x - pred
            code = 0
            if diff < 0:
                code, diff = 8, -diff
            delta = step >> 3
            if diff >= step:
                code |= 4
                diff -= step
                delta += step
            step >>= 1
            if diff >= step:
                code |= 2
                diff -= step
                delta += step
            step >>= 1
            if diff >= step:
                code |= 1
                delta += step
            pred = pred - delta if code & 8 else pred + delta
            pred = -32768 if pred < -32768 else 32767 if pred > 32767 else pred
            idx += _INDEX[code & 7]
            idx = 0 if idx < 0 else 88 if idx > 88 else idx
            if nib is None:
                nib = code
            else:
                out.append(nib | (code << 4))
                nib = None
        if nib is not None:
            out.append(nib)
        return head + bytes(out)

    def close(self):
        pass


class AdpcmDecoder:
    def __init__(self):
        self.last = b""

    def decode(self, data, samples):
        if not data:   # lost: repeat the last packet, quieter (a plain packet loss concealment)
            a = _samples(self.last[:samples * 2].ljust(samples * 2, b"\0"))
            a = array.array("h", [x // 2 for x in a])
            self.last = _pcm(a)
            return self.last
        rate = 16000 if data[0] == ADPCM16 else 8000
        pred = int.from_bytes(data[1:3], "little", signed=True)
        idx = min(88, data[3])
        out = array.array("h")
        for byte in data[4:]:
            for code in (byte & 15, byte >> 4):
                step = _STEPS[idx]
                delta = step >> 3
                if code & 4:
                    delta += step
                if code & 2:
                    delta += step >> 1
                if code & 1:
                    delta += step >> 2
                pred = pred - delta if code & 8 else pred + delta
                pred = -32768 if pred < -32768 else 32767 if pred > 32767 else pred
                idx += _INDEX[code & 7]
                idx = 0 if idx < 0 else 88 if idx > 88 else idx
                out.append(pred)
        if rate == 8000:   # 8 -> 16 kHz: linear in between
            up = array.array("h")
            for i, x in enumerate(out):
                nxt = out[i + 1] if i + 1 < len(out) else x
                up.append(x)
                up.append((x + nxt) // 2)
            out = up
        pcm = _pcm(out)[:samples * 2].ljust(samples * 2, b"\0")
        self.last = pcm
        return pcm

    def close(self):
        pass


def encoder(name):
    return OpusEncoder() if name == "opus" else AdpcmEncoder()


def decoder(name):
    return OpusDecoder() if name == "opus" else AdpcmDecoder()
