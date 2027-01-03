"""Where the voice of a BYTE call comes from and goes to. All 16 kHz mono 16-bit PCM, read and written in 20 ms steps.

  app     the app's interface records and plays (WebAudio); it hands microphone PCM to the node and fetches what to play
          (POST /api/call/audio). Default: works the same on Windows, Linux and Android.
  device  the node itself uses the sound card (python package sounddevice, optional).
  file    a WAV file is the microphone, the other side is recorded into a WAV file (tests, never a loudspeaker).
  loop    echo: what arrives is sent back (latency measurement without microphone or loudspeaker).
"""
import collections
import threading
import wave

from .codec import RATE, STEP

STEP_BYTES = STEP * 2


class AppAudio:
    """Ring buffers between the node and the app's interface. The interface posts microphone PCM and takes what to play."""

    MAX_MS = 600   # more than this waiting from the interface: the oldest goes (the interface hung or the tab slept)

    def __init__(self):
        self.lock = threading.Lock()
        self.mic = bytearray()
        self.play = collections.deque()

    def read(self):
        with self.lock:
            if len(self.mic) < STEP_BYTES:
                return None   # nothing from the interface yet: the sender sends silence
            if len(self.mic) > 6 * STEP_BYTES:   # the microphone runs ahead (bursts, other clock): keep the delay short
                del self.mic[:len(self.mic) - 3 * STEP_BYTES]
            b = bytes(self.mic[:STEP_BYTES])
            del self.mic[:STEP_BYTES]
            return b

    def write(self, pcm):
        with self.lock:
            self.play.append(pcm)
            while len(self.play) * 20 > self.MAX_MS:
                self.play.popleft()

    def exchange(self, mic_pcm):
        """The interface's side: hand in microphone PCM, take all PCM waiting to be played."""
        with self.lock:
            self.mic += mic_pcm
            if len(self.mic) > self.MAX_MS * 32:
                del self.mic[:len(self.mic) - self.MAX_MS * 32]
            out = b"".join(self.play)
            self.play.clear()
            return out

    def close(self):
        pass


class FileAudio:
    """Microphone = WAV file (16 kHz mono 16-bit, repeated), loudspeaker = WAV recording."""

    def __init__(self, source=None, record=None):
        self.src = b""
        if source:
            with wave.open(source, "rb") as w:
                if w.getframerate() != RATE or w.getnchannels() != 1 or w.getsampwidth() != 2:
                    raise ValueError("call test audio must be 16 kHz mono 16-bit")
                self.src = w.readframes(w.getnframes())
        self.pos = 0
        self.rec = None
        self.lock = threading.Lock()
        if record:
            self.rec = wave.open(record, "wb")
            self.rec.setnchannels(1)
            self.rec.setsampwidth(2)
            self.rec.setframerate(RATE)

    def read(self):
        if not self.src:
            return None
        b = self.src[self.pos:self.pos + STEP_BYTES]
        self.pos += STEP_BYTES
        if len(b) < STEP_BYTES:
            self.pos = STEP_BYTES - len(b)
            b += self.src[:self.pos]
        return b

    def write(self, pcm):
        with self.lock:
            if self.rec:
                self.rec.writeframes(pcm)

    def close(self):
        with self.lock:
            if self.rec:
                self.rec.close()
                self.rec = None


class LoopAudio:
    """Echo: everything played is the next microphone input (round trip measurement, nothing audible)."""

    def __init__(self):
        self.buf = AppAudio()

    def read(self):
        return self.buf.read()

    def write(self, pcm):
        with self.buf.lock:
            self.buf.mic += pcm

    def close(self):
        pass


class DeviceAudio:
    """Sound card through the optional package sounddevice (PortAudio)."""

    def __init__(self):
        import sounddevice   # noqa: F401  (raises ImportError when missing: the caller falls back to "app")
        self.sd = sounddevice
        self.app = AppAudio()
        self.stream = sounddevice.RawStream(samplerate=RATE, channels=1, dtype="int16", blocksize=STEP,
                                            callback=self._cb, latency="low")
        self.stream.start()

    def _cb(self, indata, outdata, frames, t, status):
        out = self.app.exchange(bytes(indata))
        need = len(outdata)
        outdata[:] = out[:need].ljust(need, b"\0")

    def read(self):
        return self.app.read()

    def write(self, pcm):
        self.app.write(pcm)

    def close(self):
        try:
            self.stream.stop()
            self.stream.close()
        except Exception:   # noqa: BLE001
            pass


def make(spec):
    """spec from the node setting call_audio: "app" (default), "device", "loop", "file:SOURCE.wav|RECORD.wav"."""
    spec = spec or "app"
    if spec == "loop":
        return LoopAudio()
    if spec.startswith("file:"):
        src, _, rec = spec[5:].partition("|")
        return FileAudio(src or None, rec or None)
    if spec == "device":
        try:
            return DeviceAudio()
        except Exception:   # noqa: BLE001
            return AppAudio()
    return AppAudio()
