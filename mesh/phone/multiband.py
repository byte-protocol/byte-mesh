"""Multi-band M-FSK: the usable audio band is cut into bands; per symbol every band sends ONE tone out of its tones
(energy detection, so the phase smearing of speech codecs does not matter). The probe measures the error rate per
band and picks bits per band (0..5 = 1..32 tones used); that is the adaptive loading.
Same interface as modem.Modem for the burst layer: tx(raw) -> samples, rx(samples, nbytes) -> raw.
"""
import numpy as np

FS = 8000
EDGE = (400.0, 3300.0)


class Multiband:
    def __init__(self, t_ms=10, bands=3, load=None, fs=FS):
        self.fs, self.n = fs, int(fs * t_ms / 1000)
        step = fs / self.n
        k0 = int(np.ceil(EDGE[0] / step))
        k1 = int(EDGE[1] / step)
        ks = np.arange(k0, k1 + 1)
        self.bands = np.array_split(ks, bands)
        self.freqs = [(b * step) for b in ks]
        t = np.arange(self.n) / fs
        r = max(1, self.n // 8)
        w = np.ones(self.n)
        w[:r] = 0.5 - 0.5 * np.cos(np.pi * np.arange(r) / r)
        w[-r:] = w[:r][::-1]
        self.win = w
        self.wave = {int(k): np.sin(2 * np.pi * k * step * t) * w for k in ks}
        self.basis = {int(k): np.exp(-2j * np.pi * k * step * t) for k in ks}
        self.load = np.array(load if load is not None else [int(np.log2(len(b))) for b in self.bands])
        self.t_ms = t_ms

    @property
    def bits_per_symbol(self):
        return int(self.load.sum())

    @property
    def rate(self):
        return self.bits_per_symbol * self.fs / self.n

    def _sync_syms(self):
        # preamble: all bands on the lowest tone, then all on the highest, alternating (known pattern)
        return [[0 if i % 2 == 0 else (1 << b) - 1 for b in self.load] for i in range(12)]

    def _mod(self, sym_rows):
        out = []
        for row in sym_rows:
            s = np.zeros(self.n)
            for band, b, v in zip(self.bands, self.load, row):
                if b:
                    s += self.wave[int(band[int(v)])]
            out.append(s)
        x = np.concatenate(out)
        return (x * (0.6 / max(1, len(self.bands))) ** 0.5 * 0.9).astype(np.float32) if False else (x * (0.7 / np.sqrt(max(1, (self.load > 0).sum())))).astype(np.float32)

    def _energies(self, x, start, count):
        seg = x[start:start + count * self.n]
        count = len(seg) // self.n
        seg = seg[:count * self.n].reshape(count, self.n)
        return seg, count

    def _decide(self, x, start, count, load=None):
        load = self.load if load is None else load
        seg, count = self._energies(x, start, count)
        res = np.zeros((count, len(self.bands)), int)
        for j, (band, b) in enumerate(zip(self.bands, load)):
            if not b:
                continue
            e = np.array([np.abs(seg @ self.basis[int(k)]) for k in band[:1 << b]])
            res[:, j] = e.argmax(0)
        return res

    def _find(self, x):
        pre = np.array(self._sync_syms())
        m = np.array([self.load > 0] * len(pre))
        floor = 0.2 * float(np.sqrt(np.mean(x ** 2))) if len(x) else 0.0
        scores = {}
        for o in range(0, min(len(x) - 14 * self.n, 40 * self.n), max(1, self.n // 16)):
            if float(np.sqrt(np.mean(x[o:o + len(pre) * self.n] ** 2))) < floor:
                continue  # silence in front of the call: all-zero guesses must not win
            scores[o] = float(((self._decide(x, o, len(pre)) == pre) & m).sum())
        if not scores:
            return 0
        top = max(scores.values())
        plateau = [o for o, v in scores.items() if v >= top - 0.5]
        # energy detection tolerates a partly shifted grid: the middle of the best plateau is the true symbol start
        return int(np.median(plateau)) + len(pre) * self.n

    def tx_symbols(self, rows):
        return self._mod(self._sync_syms() + list(rows))

    def rx_symbols(self, x, nsym):
        x = np.asarray(x, np.float32)
        return self._decide(x, self._find(x), nsym)

    def tx(self, raw):
        bits = np.unpackbits(np.frombuffer(raw, np.uint8))
        per = max(1, self.bits_per_symbol)
        nsym = -(-len(bits) // per)
        bits = np.concatenate([bits, np.zeros(nsym * per - len(bits), np.uint8)]).reshape(nsym, per)
        rows, pos = np.zeros((nsym, len(self.bands)), int), 0
        for j, b in enumerate(self.load):
            if b:
                rows[:, j] = (bits[:, pos:pos + b] * (1 << np.arange(b - 1, -1, -1))).sum(1)
                pos += b
        return self.tx_symbols(rows)

    def rx(self, x, nbytes):
        per = max(1, self.bits_per_symbol)
        nsym = -(-nbytes * 8 // per)
        rows = self.rx_symbols(x, nsym)
        cols = [((rows[:, j][:, None] >> np.arange(b - 1, -1, -1)) & 1).astype(np.uint8) for j, b in enumerate(self.load) if b]
        bits = np.concatenate(cols, 1).reshape(-1) if cols else np.zeros(0, np.uint8)
        return np.packbits(bits[:nbytes * 8]).tobytes().ljust(nbytes, b"\0")

    # -- probe: every band at its maximum, measure the error per band; then pick bits per band -------------------
    def probe(self, channel, nsym=80, seed=3):
        full = np.array([int(np.log2(len(b))) for b in self.bands])
        saved = self.load
        self.load = full
        rng = np.random.default_rng(seed)
        rows = np.stack([rng.integers(0, 1 << b, nsym) for b in full], 1)
        pad = np.zeros(1600, np.float32)
        y = channel(np.concatenate([pad, self.tx_symbols(rows), pad]))
        got = self.rx_symbols(y, nsym)
        ok = (got == rows)
        new = []
        for j, b in enumerate(full):
            # the best bit count whose own error rate is small: re-use the symbol hits at the full size
            # (errors at b bits are an upper bound for fewer bits, tones neighbouring in frequency are the confusable ones)
            ser = 1 - ok[:, j].mean()
            use = b if ser < 0.02 else b - 1 if ser < 0.1 else b - 2 if ser < 0.3 else 0 if ser > 0.6 else max(0, b - 3)
            new.append(max(0, use))
        self.load = np.array(new)
        return self.load
