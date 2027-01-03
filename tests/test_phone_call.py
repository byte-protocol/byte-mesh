"""Phone-call way: modem, burst layer with FEC, adaptive profile, bundling. Offline; speech codecs via ffmpeg (skipped without)."""
import shutil
import unittest

import numpy as np

from mesh import route_selection
from mesh.phone import bundle
from mesh.phone.frames import make_frame, read_frame, transfer
from mesh.phone.modem import Modem
from mesh.phone.multiband import Multiband
from mesh.phone.ofdm import Ofdm

NOISY = lambda x: x + np.random.default_rng(3).normal(0, 0.03, len(x)).astype(np.float32)


class Way:
    def __init__(self, rate, fail_after=None):
        self.rate, self.alive, self.got, self.fail_after = rate, True, {}, fail_after

    def send(self, seq, chunk):
        if self.fail_after is not None and len(self.got) >= self.fail_after:
            raise OSError("down")
        self.got[seq] = chunk


class T(unittest.TestCase):
    def test_kind_registered(self):
        self.assertIn("call", route_selection.KINDS)
        self.assertIn("call", route_selection.KIND_TITLES)

    def test_frame_corrects_byte_errors(self):
        f = bytearray(make_frame(5, b"hello"))
        f[3] ^= 0xFF
        f[20] ^= 0x55
        self.assertEqual(read_frame(bytes(f)), (5, b"hello"))
        for i in range(0, 30):
            f[i] ^= 0xFF
        self.assertIsNone(read_frame(bytes(f)))

    def test_fsk_transfer_with_noise(self):
        data = bytes(range(200))
        out, st = transfer(Modem(16, 16), NOISY, data)
        self.assertEqual(out, data)

    def test_multiband_and_ofdm_clean(self):
        data = bytes(range(250))
        for md in (Multiband(16, 5), Ofdm()):
            out, st = transfer(md, lambda x: x, data)
            self.assertEqual(out, data, type(md).__name__)

    @unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg missing")
    def test_through_amr_codec(self):
        from mesh.phone.codec_sim import through
        data = bytes(range(150))
        out, st = transfer(Modem(32, 10), lambda x: through(x, "amrnb_12k2"), data)
        self.assertEqual(out, data)

    def test_bundle_weighted_and_failover(self):
        data = bytes(range(256)) * 10
        a, b, c = Way(1000), Way(300), Way(300, fail_after=3)
        bundle.send(data, [a, b, c])
        merged = {}
        for w in (a, b, c):
            merged.update(w.got)
        r = bundle.Reassembly(len(bundle.split(data)))
        for s, ch in merged.items():
            r.add(s, ch)
        self.assertTrue(r.done)
        self.assertEqual(r.data(), data)
        self.assertGreater(len(a.got), len(b.got))
        self.assertLessEqual(len(c.got), 3)


if __name__ == "__main__":
    unittest.main()
