"""Adaptive OFDM through simulated codecs: python -m mesh.phone.ofdm_measure"""
import sys

import numpy as np

from .codec_sim import CODECS, through
from .ofdm import Ofdm


def raw_test(codec, nbytes=1500):
    o = Ofdm()
    pad = np.zeros(1600, np.float32)
    px = through(np.concatenate([pad, o.probe_tx(), pad]), codec)
    load = o.probe_rx(px)
    o.load = load
    if o.bits_per_symbol == 0:
        return 0, 1.0, load
    data = np.random.default_rng(5).bytes(nbytes)
    y = through(np.concatenate([pad, o.tx(data), pad]), codec)
    got = o.rx(y, nbytes)
    ber = float(np.mean(np.unpackbits(np.frombuffer(got, np.uint8)) != np.unpackbits(np.frombuffer(data, np.uint8))))
    return o.rate, ber, load


def main():
    print("codec raw_bps ber carriers_used avg_bits")
    for codec in sys.argv[1:] or CODECS:
        rate, ber, load = raw_test(codec)
        print(codec, round(rate), round(ber, 4), int((load > 0).sum()), round(float(load.mean()), 2), flush=True)


if __name__ == "__main__":
    main()
