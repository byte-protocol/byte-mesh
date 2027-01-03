"""A UDP socket whose bind fails is closed at once (mesh/p2p.py make_socket, release watch run 14).

Before, the IPv6 socket of a failed bind stayed open until the garbage collector found it (42 ResourceWarnings
in one suite run, p2p.py line 472) and the last one of a busy port lived on with the raised error."""
import gc
import socket
import unittest
import warnings

from mesh import p2p


class MakeSocketCloses(unittest.TestCase):
    def test_both_binds_fail_and_no_socket_stays_open(self):
        made = []
        real = socket.socket

        class Busy(real):
            def bind(self, addr):
                raise OSError(10048, "address in use")

        def fake(*a, **kw):
            s = Busy(*a, **kw)
            made.append(s)
            return s

        p2p.socket.socket = fake
        try:
            with warnings.catch_warnings(record=True) as seen:
                warnings.simplefilter("always", ResourceWarning)
                with self.assertRaises(OSError):
                    p2p.P2P.make_socket(0)
                gc.collect()
        finally:
            p2p.socket.socket = real
        self.assertTrue(made)
        self.assertTrue(all(s.fileno() == -1 for s in made), "a socket with a failed bind is still open")
        self.assertFalse([w for w in seen if issubclass(w.category, ResourceWarning)])

    def test_a_free_port_still_opens(self):
        s, fam = p2p.P2P.make_socket(0)
        try:
            self.assertIn(fam, (socket.AF_INET6, socket.AF_INET))
            self.assertNotEqual(s.fileno(), -1)
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
