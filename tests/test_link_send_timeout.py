"""A neighbour that stops reading must never stall the sender (15.12.2026, Phone C at the Phone A hotspot: sendall to a hung Wi-Fi
link blocked the node's tick for minutes, so offers, chat retries and friend request retries stood still).
Since 0.45 every link socket has a send timeout (mesh/link.py SEND_TIMEOUT, SO_SNDTIMEO): the send raises, the link counts
as closed, the caller goes on.

python -X utf8 -m unittest tests.test_link_send_timeout -v
"""
import os
import socket
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import link  # noqa: E402


class SendTimeout(unittest.TestCase):
    def test_stalled_peer_raises_and_closes_the_link(self):
        a, b = socket.socketpair()
        try:
            link.set_send_timeout(a, 1)
            l = link.Link(a, "wifi", {"id": "ab" * 32, "name": "x"}, b"\x01" * 32, b"\x02" * 32, "test")
            t0 = time.time()
            with self.assertRaises(OSError):
                for _ in range(10000):          # b never reads: the buffers fill, then the send must give up
                    l.send({"type": "offers"}, b"z" * 65536)
            self.assertLess(time.time() - t0, 10)
            self.assertFalse(l.open)
            with self.assertRaises(OSError):    # a closed link refuses at once, it never blocks again
                l.send({"type": "ping"})
        finally:
            a.close()
            b.close()


if __name__ == "__main__":
    unittest.main()
