"""Goodput over simulated voice codecs: python -m mesh.phone.measure"""
import sys

import numpy as np

from .codec_sim import CODECS, through
from .frames import transfer
from .modem import Modem

PROFILES = {"safe": (4, 30), "robust": (16, 16), "normal": (16, 10), "fast": (32, 10)}


def main():
    data = np.random.default_rng(7).bytes(1000)
    print("codec profile raw_bps ok rounds airtime_s goodput_bps")
    for codec in sys.argv[1:] or CODECS:
        for name, (m, t) in PROFILES.items():
            md = Modem(m, t)
            out, st = transfer(md, lambda x: through(x, codec), data)
            print(codec, name, round(md.rate), st["ok"] and out == data, st["rounds"], st["airtime_s"], st["goodput_bps"], flush=True)


if __name__ == "__main__":
    main()
