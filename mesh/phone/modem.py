"""Audio modem for a voice call: M-FSK with a guard slot, tuned to survive speech codecs (AMR/GSM) at 8 kHz.

One symbol = one tone out of M, T seconds long, raised-cosine edges. The receiver cuts the signal at the
symbol grid (found with a sync preamble) and picks the strongest tone per slot (non-coherent, so the codec's
phase changes do not matter). Bits per symbol = log2(M). No file or speaker access here: samples in, samples out.
"""
import numpy as np

FS = 8000
BAND = (450.0, 2900.0)
PREAMBLE = [0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0]  # alternating sync pattern over the two outer tones


class Modem:
    def __init__(self, m=16, t_ms=30, fs=FS):
        self.m, self.fs = m, fs
        self.n = int(fs * t_ms / 1000)
        self.bits = int(np.log2(m))
        # tone k sits on the grid f = k0 + k/T so that the tones stay orthogonal over one symbol
        step = fs / self.n
        k0 = int(np.ceil(BAND[0] / step))
        spread = max(1, int((BAND[1] - BAND[0]) / step) // (m - 1)) if m > 2 else 1
        self.freqs = [(k0 + i * spread) * step for i in range(m)]
        t = np.arange(self.n) / fs
        w = np.ones(self.n)
        r = max(1, self.n // 8)
        w[:r] = 0.5 - 0.5 * np.cos(np.pi * np.arange(r) / r)
        w[-r:] = w[:r][::-1]
        self.tones = np.array([np.sin(2 * np.pi * f * t) * w for f in self.freqs])
        self.basis = np.array([np.exp(-2j * np.pi * f * t) for f in self.freqs])
        self.rate = self.bits * fs / self.n  # raw bit/s

    def sym_from_bytes(self, data: bytes):
        bits = np.unpackbits(np.frombuffer(data, np.uint8))
        pad = (-len(bits)) % self.bits
        bits = np.concatenate([bits, np.zeros(pad, np.uint8)]).reshape(-1, self.bits)
        return (bits * (1 << np.arange(self.bits - 1, -1, -1))).sum(1)

    def bytes_from_sym(self, sym, nbytes):
        bits = ((np.asarray(sym)[:, None] >> np.arange(self.bits - 1, -1, -1)) & 1).astype(np.uint8).reshape(-1)
        return np.packbits(bits[:nbytes * 8]).tobytes()

    def modulate(self, sym):
        pre = [self.m - 1 if b else 0 for b in PREAMBLE]
        allsym = pre + list(sym)
        return (np.concatenate([self.tones[s] for s in allsym]) * 0.7).astype(np.float32)

    def _energy(self, x, start, count):
        seg = x[start:start + count * self.n]
        count = len(seg) // self.n
        seg = seg[:count * self.n].reshape(count, self.n)
        return np.abs(seg @ self.basis.T)

    def demodulate(self, x, nsym):
        """Find the symbol grid with the preamble, return nsym hard decisions."""
        x = np.asarray(x, np.float32)
        pre = np.array([self.m - 1 if b else 0 for b in PREAMBLE])
        best, best_off = -1, 0
        step = max(1, self.n // 16)
        for off in range(0, min(len(x) - self.n, 4 * self.n * len(PREAMBLE)), step):
            e = self._energy(x, off, len(PREAMBLE))
            if len(e) < len(PREAMBLE):
                break
            score = (e[np.arange(len(PREAMBLE)), pre] / (e.sum(1) + 1e-9)).sum()
            if score > best:
                best, best_off = score, off
        # refine to the first preamble symbol: offset may lie one symbol early; the score above is global max
        e = self._energy(x, best_off + len(PREAMBLE) * self.n, nsym)
        return e.argmax(1)[:nsym], best_off, best / len(PREAMBLE)

    # same interface as Multiband/Ofdm for the burst layer
    @property
    def bits_per_symbol(self):
        return self.bits

    def tx(self, raw):
        return self.modulate(self.sym_from_bytes(raw))

    def rx(self, x, nbytes):
        nsym = -(-nbytes * 8 // self.bits)
        sym, _, _ = self.demodulate(x, nsym)
        return self.bytes_from_sym(sym, nbytes).ljust(nbytes, bytes(1))
