"""Pick the best profile for a call: probe the channel with each family, test a short burst, keep the best goodput.

Families: single-tone M-FSK (works through the worst codecs), multi-band M-FSK (about 2x faster on speech codecs) and
adaptive OFDM (several kbit/s where the codec keeps the waveform: AMR-WB high modes, EVS TCX modes - the latter only
simulated with Opus as a stand-in, not measured on a real network).
"""
import numpy as np

from .frames import transfer
from .modem import Modem
from .multiband import Multiband
from .ofdm import Ofdm, N


def candidates(channel):
    pad = np.zeros(1600, np.float32)
    out = [("fsk16x16", Modem(16, 16)), ("fsk16x10", Modem(16, 10)), ("fsk32x10", Modem(32, 10))]
    for t, b in ((10, 3), (16, 5), (20, 6)):
        mb = Multiband(t, b)
        mb.probe(channel)
        if mb.bits_per_symbol:
            out.append((f"multiband{t}x{b}", mb))
    o = Ofdm()
    load = o.probe_rx(channel(np.concatenate([pad, o.probe_tx(), pad])))
    if load.sum():
        o.load = load
        out.append(("ofdm", o))
    return out


def choose(channel, test_bytes=300):
    """Returns (name, modem, goodput_bps, table) with the measured goodput for every candidate."""
    data = np.random.default_rng(9).bytes(test_bytes)
    table, best = {}, (None, None, 0)
    for name, md in candidates(channel):
        out, st = transfer(md, channel, data, max_rounds=4)
        table[name] = st["goodput_bps"] if st["ok"] and out == data else 0
        if table[name] > best[2]:
            best = (name, md, table[name])
    return best[0], best[1], best[2], table
