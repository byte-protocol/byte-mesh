"""BYTE over SMS: sealing, segments, repair of a lost segment, tag recognition, cost guard.

python -m unittest tests.test_sms -v
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import sms  # noqa: E402
from mesh.crypto import CryptoError, Sealer, SigningKey  # noqa: E402


class Sms(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = SigningKey(), Sealer(), Sealer()

    def test_roundtrip_with_loss_of_each_segment(self):
        body = os.urandom(400)
        sealed = sms.pack_message(self.a, self.b.pub, body)
        frames = sms.split(sealed, self.b.pub)
        self.assertTrue(all(len(f) <= 133 for f in frames))
        for lost in range(len(frames)):
            r, out = sms.Reassembly(self.b.pub), None
            for j in reversed(range(len(frames))):
                if j != lost:
                    out = r.add(frames[j]) or out
            self.assertEqual(out, sealed, lost)
            self.assertEqual(sms.open_message(self.b, out), (self.a.id, body))

    def test_two_lost_not_repaired(self):
        frames = sms.split(sms.pack_message(self.a, self.b.pub, os.urandom(400)), self.b.pub)
        r = sms.Reassembly(self.b.pub)
        self.assertIsNone([r.add(f) for f in frames[2:]][-1])

    def test_foreign_tag_is_forwarded_not_readable(self):
        sealed = sms.pack_message(self.a, self.b.pub, b"hi")
        self.assertEqual(sms.Reassembly(self.c.pub).add(sms.split(sealed, self.b.pub)[0]), "forward")
        with self.assertRaises(CryptoError):
            sms.open_message(self.c, sealed)

    def test_text_encoding_fits_160(self):
        sealed = sms.pack_message(self.a, self.b.pub, b"x" * 300)
        for f in sms.split(sealed, self.b.pub, seg=sms.SEG_TEXT):
            t = sms.to_text(f)
            self.assertLessEqual(len(t), 160)
            self.assertEqual(sms.from_text(t), f)

    def test_too_big(self):
        with self.assertRaises(ValueError):
            sms.split(os.urandom(5000), self.b.pub)

    def test_cost_guard(self):
        with tempfile.TemporaryDirectory() as d:
            g = sms.CostGuard(sms.SmsBook(os.path.join(d, "b.json")), per_day=5)
            self.assertFalse(g.allow(1, "2026-12-11"))      # cost not confirmed
            g.book.confirm_cost()
            self.assertTrue(g.allow(4, "2026-12-11"))
            self.assertFalse(g.allow(2, "2026-12-11"))      # daily limit
            self.assertTrue(g.allow(2, "2026-12-12"))

    def test_number_check_blocks_costly_numbers(self):
        """Audit 11.12.2026: the node handed any saved number to the phone app; premium, foreign and satellite numbers
        could have cost real money. Since 15.12.2026 (owner 21:19) the home country is the user's own pick, no factory
        one: only ordinary numbers of that country pass, stored as E.164."""
        with self.assertRaises(ValueError):
            sms.check_number("+41 79 000 00 01")                 # no home country chosen: nothing passes
        cases = {
            "CH": ((("+41 79 000 00 01", "+41790000001"), ("079 000 00 01", "+41790000001"),
                    ("0041 44 123 45 67", "+41441234567"), ("+41 (0)79 123 45 67", "+41791234567")),
                   ("0900 123 456", "+41 906 123 456", "0848 123 456", "0800 123 456", "1818", "112", "+1 212 555 1234",
                    "+49 30 12345678", "+881 1234567", "+41 79 000 00 01;9", "*31#0790000001", "079 000 00 01 p9", "",
                    None, "tel:+41790000001")),
            "DE": ((("030 12345678", "+493012345678"), ("+49 151 1234 5678", "+4915112345678"), ("0049 89 123456", "+4989123456")),
                   ("0900 1234567", "0137 123456", "0180 1234567", "+41 79 000 00 01", "+870 123456", "110")),
            "US": ((("(212) 555-1234", "+12125551234"), ("1 212 555 1234", "+12125551234"), ("+1 415 555 0100", "+14155550100")),
                   ("900 555 1234", "+1 876 555 1234", "+44 20 7946 0000", "911")),
            "IT": ((("06 1234 5678", "+390612345678"), ("+39 347 123 4567", "+393471234567")), ("899 123 456", "+33 1 23 45 67 89")),
            "JM": ((("876 555 1234", "+18765551234"),), ("+1 212 555 1234",)),
            "IN": ((("+91 98765 43210", "+919876543210"), ("098765 43210", "+919876543210")), ("+92 300 1234567",)),
        }
        for home, (good, bad) in cases.items():
            for ok, e164 in good:
                self.assertEqual(sms.check_number(ok, home), e164, (home, ok))
            for x in bad:
                with self.assertRaises(ValueError, msg=(home, x)):
                    sms.check_number(x, home)
        with self.assertRaises(ValueError):
            sms.check_number("+41 79 000 00 01", "XX")           # unknown country
        with tempfile.TemporaryDirectory() as d:
            book = sms.SmsBook(os.path.join(d, "b.json"))
            self.assertIsNone(book.home)                          # no factory home country
            with self.assertRaises(ValueError):
                book.set_number(self.b.pub, "079 000 00 01")
            book.set_home("CH")
            with self.assertRaises(ValueError):
                book.set_number(self.b.pub, "0900 123 456")
            book.d["numbers"][self.b.pub] = "0900123456"          # saved by an old version: still never used
            book.confirm_cost()
            way = sms.SmsWay(self.a, Sealer(), book, sms.CostGuard(book))
            self.assertIsNone(way.outbox(self.b.pub, b"hi"))
            book.set_number(self.b.pub, "079 000 00 01")
            self.assertTrue(all(n == "+41790000001" for n, _ in way.outbox(self.b.pub, b"hi")))
            book.set_home("DE")                                   # moved: the old home-country number is foreign now, never used
            self.assertIsNone(way.outbox(self.b.pub, b"hi"))

    def test_foreign_frames_kept_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            book = sms.SmsBook(os.path.join(d, "b.json"))
            way = sms.SmsWay(self.a, Sealer(), book, sms.CostGuard(book))
            frame = sms.to_text(sms.split(b"x" * 50, self.c.pub)[0])
            for _ in range(sms.RELAY_MAX + 50):
                way.inbox(frame)
            self.assertEqual(len(way.relay), sms.RELAY_MAX)

    def test_way_two_phones(self):
        import base64
        from mesh.crypto import SigningKey as SK
        with tempfile.TemporaryDirectory() as d:
            sk_a, se_a, sk_b, se_b = SK(), Sealer(), SK(), Sealer()
            book_a = sms.SmsBook(os.path.join(d, "a.json"))
            book_a.set_home("CH")
            book_a.set_number(se_b.pub, "+41790000000")
            way_a = sms.SmsWay(sk_a, se_a, book_a, sms.CostGuard(book_a))
            way_b = sms.SmsWay(sk_b, se_b, sms.SmsBook(os.path.join(d, "b.json")), None)
            self.assertIsNone(way_a.outbox(se_b.pub, b"x"))          # cost not confirmed
            book_a.confirm_cost()
            out = way_a.outbox(se_b.pub, b"pay 5 BYTE")
            self.assertEqual({n for n, _ in out}, {"+41790000000"})
            got = None
            for _, f in out[1:]:                                     # first segment lost in the network
                got = way_b.inbox(base64.b64encode(f).decode()) or got
            self.assertEqual(got, (sk_a.id, b"pay 5 BYTE"))


if __name__ == "__main__":
    unittest.main()
