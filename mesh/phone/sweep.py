import sys, numpy as np
from .modem import Modem
from .codec_sim import through, CODECS
rng = np.random.default_rng(1)
data = rng.bytes(300)
print("codec m t_ms raw_bps SER")
for codec in sys.argv[1:] or CODECS:
    for m in (8, 16, 32, 64):
        for t in (8, 10, 12.5, 16):
            md = Modem(m, t)
            sym = md.sym_from_bytes(data)
            y = through(np.concatenate([np.zeros(800, np.float32), md.modulate(sym), np.zeros(800, np.float32)]), codec)
            d, off, sc = md.demodulate(y, len(sym))
            ser = float(np.mean(d != sym[:len(d)])) if len(d) == len(sym) else 1.0
            print(codec, m, t, round(md.rate), round(ser, 3), flush=True)
