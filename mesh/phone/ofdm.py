"""Multicarrier audio modem (OFDM, differential PSK per carrier) with channel probe and adaptive bit loading.

Each carrier carries 0..4 bits per symbol as a phase step against the same carrier in the previous symbol, so the
unknown phase of the speech codec/line does not matter. At the start of a call a probe (known random phase steps on all
carriers) is sent; the receiver measures the phase scatter per carrier and returns a loading table (bits per carrier).
"""
import numpy as np

FS = 8000
N = 128                     # FFT size: carrier spacing 62.5 Hz
CP = 32                     # cyclic prefix; symbol = 160 samples = 20 ms
BINS = np.arange(7, 53)     # 437 Hz .. 3250 Hz
SYM_RATE = FS / (N + CP)
# phase scatter (rad) a carrier may have for 1..4 bits: about margin / 3.5
LIMIT = {1: 0.45, 2: 0.22, 3: 0.11, 4: 0.055}
RMS = 0.18


class Ofdm:
    rate_name = "ofdm"

    def __init__(self, load=None, fs=FS):
        self.fs = fs
        self.load = np.array(load if load is not None else [2] * len(BINS))
        self.pre_syms = 6
        rng = np.random.default_rng(42)
        self.ref = np.exp(2j * np.pi * rng.integers(0, 4, len(BINS)) / 4 + 0.25j)

    # -- time domain ---------------------------------------------------------
    def _symbol(self, phases):
        spec = np.zeros(N, complex)
        spec[BINS] = phases
        spec[N - BINS] = np.conj(phases)
        t = np.fft.ifft(spec).real
        return np.concatenate([t[-CP:], t])

    def _scale(self, x):
        return (x * (RMS / (np.sqrt(np.mean(x ** 2)) + 1e-9))).astype(np.float32)

    def _spectra(self, x, start, count):
        out = []
        for i in range(count):
            s = x[start + i * (N + CP) + CP: start + (i + 1) * (N + CP)]
            if len(s) < N:
                break
            out.append(np.fft.fft(s)[BINS])
        return np.array(out)

    def _preamble(self):
        # reference symbol repeated with alternating sign: sharp correlation peak, also the phase reference
        return [self.ref * (1 if i % 2 == 0 else -1) for i in range(self.pre_syms)]

    def _sync(self, x):
        tpl = np.concatenate([self._symbol(p) for p in self._preamble()])
        n = min(len(x), 6 * len(tpl))
        c = np.correlate(x[:n], tpl, "valid")
        # normalise by local energy so the loudest part of the stream does not win
        e = np.sqrt(np.convolve(x[:n] ** 2, np.ones(len(tpl)), "valid") + 1e-9)
        return int(np.argmax(np.abs(c) / e))

    # -- steps ---------------------------------------------------------------
    def tx_steps(self, steps):
        """steps: array (nsym, ncarrier) of integers (phase step in units of 2*pi/2^b given by load)."""
        cur = self.ref.copy()
        syms = list(self._preamble())
        cur = syms[-1].copy() if False else self.ref * (-1)  # last preamble symbol
        for row in steps:
            cur = cur * np.exp(2j * np.pi * row / np.where(self.load > 0, 2.0 ** self.load, 1))
            syms.append(cur.copy())
        return self._scale(np.concatenate([self._symbol(p) for p in syms]))

    def rx_steps(self, x, nsym):
        x = np.asarray(x, np.float32)
        start = self._sync(x)
        sp = self._spectra(x, start, self.pre_syms + nsym)
        if len(sp) < self.pre_syms + nsym:
            return None
        prev = sp[self.pre_syms - 1:-1]
        cur = sp[self.pre_syms:]
        d = cur * np.conj(prev)
        ph = np.angle(d) / (2 * np.pi)   # fraction of a turn
        return ph

    # -- bits ----------------------------------------------------------------
    @property
    def bits_per_symbol(self):
        return int(self.load.sum())

    @property
    def rate(self):
        return self.bits_per_symbol * SYM_RATE

    def tx(self, raw: bytes):
        bits = np.unpackbits(np.frombuffer(raw, np.uint8))
        per = self.bits_per_symbol
        nsym = -(-len(bits) // per)
        bits = np.concatenate([bits, np.zeros(nsym * per - len(bits), np.uint8)])
        steps = np.zeros((nsym, len(BINS)))
        pos = 0
        for c, b in enumerate(self.load):
            if b == 0:
                continue
            blk = bits[pos:pos + nsym * b].reshape(nsym, b)
            pos += nsym * b
            steps[:, c] = (blk * (1 << np.arange(b - 1, -1, -1))).sum(1)
        return self.tx_steps(steps)

    def rx(self, x, nbytes):
        per = self.bits_per_symbol
        nsym = -(-nbytes * 8 // per)
        ph = self.rx_steps(x, nsym)
        if ph is None:
            return bytes(nbytes)
        cols = []
        for c, b in enumerate(self.load):
            if b == 0:
                continue
            v = np.round(ph[:, c] * 2 ** b).astype(int) % (2 ** b)
            cols.append(((v[:, None] >> np.arange(b - 1, -1, -1)) & 1).astype(np.uint8).reshape(-1))
        bits = np.concatenate(cols) if cols else np.zeros(0, np.uint8)
        # undo the per-carrier blocking of tx(): carriers were concatenated column-wise
        return np.packbits(bits[:nbytes * 8]).tobytes() if False else self._unblock(cols, nsym, nbytes)

    def _unblock(self, cols, nsym, nbytes):
        # tx laid the bit stream out carrier after carrier (nsym*b bits each); rebuild in the same order
        return np.packbits(np.concatenate(cols)[:nbytes * 8]).tobytes() if cols else bytes(nbytes)

    # -- probe ---------------------------------------------------------------
    def probe_tx(self, nsym=60, seed=1):
        self.load = np.array([4] * len(BINS))
        rng = np.random.default_rng(seed)
        self._probe = rng.integers(0, 16, (nsym, len(BINS)))
        return self.tx_steps(self._probe)

    def probe_rx(self, x, nsym=60, seed=1):
        """Receiver side: measure per-carrier phase scatter, return the loading table (bits per carrier)."""
        self.load = np.array([4] * len(BINS))
        ph = self.rx_steps(x, nsym)
        if ph is None:
            return np.zeros(len(BINS), int)
        want = np.random.default_rng(seed).integers(0, 16, (nsym, len(BINS))) / 16.0
        err = (ph - want + 0.5) % 1.0 - 0.5
        sigma = np.sqrt(np.mean((err * 2 * np.pi) ** 2, 0))
        load = np.zeros(len(BINS), int)
        for b in (1, 2, 3, 4):
            load[sigma < LIMIT[b]] = b
        return load
