import json
import os
import unittest

from mesh import codebook as c


class Codebook(unittest.TestCase):
    def test_roundtrip_and_smaller(self):
        msgs = [{"type": "data", "rid": os.urandom(8).hex(), "promised": 0, "bytes": 651},
                {"type": "pong", "t": 1796947662.98, "nr": 0},
                {"type": "reply", "rid": os.urandom(8).hex(), "nr": 3, "end": True},
                {"type": "payment", "receipt": os.urandom(60).hex(), "ref": os.urandom(8).hex(), "t": 1.5},
                {"type": "x", "neg": -7, "unknown_key": [1, None, False, "\u00e4"]}]
        for m in msgs:
            e = c.encode_header(m)
            self.assertEqual(c.decode_header(e), m)
            if m["type"] != "x":
                self.assertLess(len(e), len(json.dumps(m, separators=(",", ":"))) * 0.6)
        h, raw = c.unpack(c.pack(msgs[0], b"RAW"))
        self.assertEqual((h, raw), (msgs[0], b"RAW"))

    def test_text_languages(self):
        for t in ("Hallo, wie geht es dir?", "Bonjour, comment vas-tu ?", "¿Dónde estás ahora?", "x"):
            self.assertEqual(c.unpack_text(c.pack_text(t)), t)
        self.assertLess(len(c.pack_text("Ich habe die Zahlung erhalten")), 20)

    def test_wrong_version_is_refused(self):
        with self.assertRaises(ValueError):
            c.unpack(b"\xc9" + b"\x00")

    def test_deflate_bomb_is_refused(self):
        """Audit 2026-12-11: a few kB of deflate expanded without limit (about 1000x) on every slow way."""
        bomb = c._deflate(b"\x00" * (4 << 20))
        self.assertLess(len(bomb), 8000)
        with self.assertRaises(ValueError):
            c.unpack_text(b"\x01" + bomb)
        with self.assertRaises(ValueError):
            c.decode_header(b"\x01" + bomb)
        big = "x" * 300_000                      # a large, legitimate text still goes through
        self.assertEqual(c.unpack_text(c.pack_text(big)), big)


if __name__ == "__main__":
    unittest.main()
