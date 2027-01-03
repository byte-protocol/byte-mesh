"""Two nodes connect over a simulated voice call (speech codec in the line) and exchange an encrypted chat message."""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.node import Node  # noqa: E402
from mesh.phone.codec_sim import through  # noqa: E402
from mesh.phone.modem import Modem  # noqa: E402
from mesh.phone.stream import PhoneSocket, SimLine  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402


def wait(cond, secs):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.2)
    return False


class PhoneLink(unittest.TestCase):
    def run_call(self, channel, drop=0.0):
        folder = tempfile.mkdtemp()
        try:
            a = Node(make_config(folder, "Anna", 18601))
            b = Node(make_config(folder, "Ben", 18602))
            la, lb = SimLine.pair(channel, drop)
            m = Modem(16, 16)
            sa, sb = PhoneSocket(la, m), PhoneSocket(lb, m)
            a.attach_stream(sa, True)
            b.attach_stream(sb, False)
            t0 = time.time()
            self.assertTrue(wait(lambda: b.signing_key.id in a.links and a.signing_key.id in b.links, 240), "no link over the call")
            kinds = (a.links[b.signing_key.id].kind, b.links[a.signing_key.id].kind)
            self.assertEqual(kinds, ("call", "call"))
            self.assertTrue(wait(lambda: b.signing_key.id in a.topo, 240), "offer of Ben did not arrive")
            res = a.send_chat(b.signing_key.id, "Hello over the phone line")
            ok = wait(lambda: any(c.get("text") == "Hello over the phone line" and c["direction"] == "in" for c in b.chat), 240)
            return ok, time.time() - t0, round(sa.airtime + sb.airtime), (a, b)
        finally:
            for n in (a, b):
                n.running = False
                for l in list(n.links.values()):
                    l.close()
            sa.close(); sb.close()
            shutil.rmtree(folder, ignore_errors=True)

    def test_chat_over_amr_call(self):
        ok, secs, air, _ = self.run_call(lambda x: through(x, "amrnb_12k2"))
        print(f"\nlink + chat over simulated AMR-NB call: ok={ok}, wall {secs:.0f} s, audio sent {air} s (both sides)")
        self.assertTrue(ok)

    def test_survives_lost_bursts(self):
        ok, secs, air, _ = self.run_call(lambda x: x, drop=0.25)
        print(f"\nlink + chat with 25% lost bursts: ok={ok}, audio sent {air} s")
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
