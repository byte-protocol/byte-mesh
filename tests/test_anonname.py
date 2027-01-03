"""Anonymous device names (mesh/anonname.py, owner 12.12. 07:53): no computer name, phone model or MAC goes out.

python -X utf8 -m unittest tests.test_anonname -v"""
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import anonname  # noqa: E402


class Names(unittest.TestCase):
    def test_system_names_are_replaced(self):
        nid = "a1b2c3d4" * 8
        for n in ("DESKTOP-7Q2K9ZB", "LAPTOP-XY12", "WIN-ABC", socket.gethostname(), "phone C 9A", "M2006C3LG", "HUAWEI phone A",
                  "VOG-L29", "SM-G991B", "Pixel 7", "", None, "phone 64:76:BA:B0:5E:C3"):
            self.assertEqual(anonname.clean(n, nid), anonname.anon(nid), n)
        self.assertRegex(anonname.anon(nid), r"^BYTE-[A-Z][a-z]+[0-9A-F]{2}$")
        self.assertEqual(anonname.anon(nid), anonname.anon(nid))               # stable per key
        self.assertNotEqual(anonname.anon(nid), anonname.anon("ffff" + nid[4:]))

    def test_nicknames_stay(self):
        for n in ("Genesis", "PC", "Ultrabook", "Garden", "Winter", "the owner's Telefon"):
            self.assertEqual(anonname.clean(n, "00" * 32), n)


if __name__ == "__main__":
    unittest.main(verbosity=2)
