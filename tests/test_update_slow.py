"""An update over a slow way and over a device that does not run the file itself (15.12.2026, task f678).

Real failure: the Phone A (0.54, mobile data) had only a Bluetooth link to the PC, the release holder. It asked for a
192 KB piece of the 0.55 APK; the PC sent it from the reader thread of that link (~13 kB/s, longer than 15 s), read
nothing meanwhile and closed the link as silent («no sign of life for 15 s»), every 25 s, for hours. The phone stood at
«Loading over BYTE 0%». And a device only handed on a file it had loaded for itself (same platform): a computer between
the holder and a phone never carried the APK.

python -I -X utf8 -m unittest tests.test_update_slow -v
"""
import hashlib
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh import node as nodemod, transfer, update  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.link import Link  # noqa: E402
from mesh.node import Node  # noqa: E402
from test_bt_slow_link import Slow  # noqa: E402
from test_mesh import make_config  # noqa: E402

RELEASE = SigningKey()


def wait(cond, s=15):
    t0 = time.time()
    while time.time() - t0 < s:
        if cond():
            return True
        time.sleep(0.1)
    return False


def release(folder, apk_size):
    rel = os.path.join(folder, "release")
    os.makedirs(rel)
    ap = os.path.join(rel, "byte-android-60.apk")
    with open(ap, "wb") as f:
        f.write(os.urandom(apk_size))
    files = {"android": {"url": os.path.basename(ap), "sha256": hashlib.sha256(open(ap, "rb").read()).hexdigest(),
                         "size": apk_size}}
    with open(os.path.join(rel, "byte-update.json"), "w") as f:
        json.dump(update.sign_manifest(RELEASE, 9, 1, 1, 60, files=files), f)
    return rel, files["android"]["sha256"]


class SentPieces(unittest.TestCase):
    def test_a_frame_leaving_in_pieces_is_a_sign_of_life_of_the_sender(self):
        x, y = socket.socketpair()
        a = Link(Slow(x, 40000), "bluetooth", {"id": "b", "name": "B"}, b"\1" * 32, b"\2" * 32, "a")
        b = Link(y, "bluetooth", {"id": "a", "name": "A"}, b"\2" * 32, b"\1" * 32, "b")
        threading.Thread(target=lambda: b.receive(), daemon=True).start()
        old = a.last_life()
        threading.Thread(target=lambda: a.send({"type": "upd_part"}, b"x" * 120000), daemon=True).start()   # ~3 s
        time.sleep(1.5)
        self.assertGreater(a.last_life(), old + 1)   # nothing came in, but the frame keeps leaving: alive
        self.assertLess(time.time() - a.last_tx, 1.0)   # one 16 KB piece leaves every ~0.4 s
        a.close()
        b.close()

    def test_gossip_does_not_wait_for_a_busy_link(self):
        x, y = socket.socketpair()
        a = Link(x, "bluetooth", {"id": "b", "name": "B"}, b"\1" * 32, b"\2" * 32, "a")
        b = Link(y, "bluetooth", {"id": "a", "name": "A"}, b"\2" * 32, b"\1" * 32, "b")
        with a._lock:   # a big frame is leaving
            t0 = time.time()
            a.send_soon({"type": "sh_karten"})
            self.assertLess(time.time() - t0, 0.2)
        self.assertEqual(b.receive()[0]["type"], "sh_karten")   # sent once the link was free
        a.close()
        b.close()

    def test_a_hanging_link_gets_one_sender_thread_and_a_short_queue(self):
        # 0.58 on the PC, 18:33-19:05: one thread per waiting card behind a link that hung, ~3000 threads, node dead
        x, y = socket.socketpair()
        a = Link(x, "wifi", {"id": "b", "name": "B"}, b"" * 32, b"" * 32, "a")
        n0 = threading.active_count()
        a._lock.acquire()   # the link hangs in a send
        for i in range(500):
            a.send_soon({"type": "sh_karten", "i": i})
        self.assertLessEqual(threading.active_count() - n0, 1)
        self.assertLessEqual(len(a._soon), 32)
        a._lock.release()
        b = Link(y, "wifi", {"id": "a", "name": "A"}, b"" * 32, b"" * 32, "b")
        got = []
        while 499 not in got and len(got) < 40:
            got.append(b.receive()[0]["i"])
        self.assertEqual(got[-1], 499)   # the newest ones arrive, at most 32 + the one that was already leaving
        self.assertLessEqual(len(got), 33)
        a.close()
        b.close()

    def test_a_short_rest_of_the_only_source_does_not_end_the_round(self):
        d = tempfile.mkdtemp()
        data = os.urandom(3000)
        pf = transfer.PieceFile(os.path.join(d, "f"), len(data), hashlib.sha256(data).hexdigest(), 1000)
        calls = []

        def fetch(k, i):
            calls.append(i)
            if len(calls) == 2:   # one miss (a slow piece that came too late): the source rests 2 s
                return None
            return data[i * 1000:(i + 1) * 1000], None
        t0 = time.time()
        self.assertTrue(transfer.pull(pf, transfer.Sources(), lambda: ["pc"], fetch))
        self.assertGreaterEqual(time.time() - t0, 1.5)
        self.assertEqual(open(pf.finish(), "rb").read(), data)
        shutil.rmtree(d, ignore_errors=True)


class SlowWay(unittest.TestCase):
    """Holder and phone over one slow way: every piece takes longer than the silence limit of that way."""

    def setUp(self):
        self.dead = dict(nodemod.LINK_DEAD_SLOW)
        nodemod.LINK_DEAD_SLOW["bluetooth"] = 2          # 15 s in life; a piece below takes ~3.5 s
        self.folder = tempfile.mkdtemp()
        rel, self.sha = release(self.folder, 2 * update.PART + 999)
        pub = {"update_pub": RELEASE.id, "update_start": {RELEASE.id: "release"}, "update_part_wait_s": 2, "update_over_relays": False}
        self.holder = Node(make_config(self.folder, "PC", 18791, update_dir=rel, update_platform="windows", **pub))
        self.phone = Node(make_config(self.folder, "Phone A", 18792, update_platform="android", **pub))
        self.holder.updates.app, self.phone.updates.app = 60, 54   # a receiver of today: whole 192 KB pieces
        self.holder.start()
        self.phone.start()

    def tearDown(self):
        nodemod.LINK_DEAD_SLOW.clear()
        nodemod.LINK_DEAD_SLOW.update(self.dead)
        for n in (self.holder, self.phone):
            n.running = False
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_the_phone_gets_the_apk_and_the_link_holds(self):
        x, y = socket.socketpair()
        self.holder.attach_stream(Slow(x, 56000), True, "bluetooth", "bt phone")
        self.phone.attach_stream(y, False, "bluetooth", "bt pc")
        self.assertTrue(wait(lambda: self.phone.links and self.holder.links, 10))
        self.phone.update_check()
        self.assertTrue(wait(lambda: self.phone.updates.state()["downloaded"], 60), self.phone.updates.error)
        self.assertEqual(update.UpdateState._sha(self.phone.updates.apk_path), self.sha)
        lost = [e["text"] for n in (self.holder, self.phone) for e in n.events if e.get("type") == "disconnected"]
        self.assertEqual(lost, [])   # before: «no sign of life for 2 s» on every piece, the phone stayed at 0 %


class HandedOn(unittest.TestCase):
    """Holder (Windows) - computer (Linux, already current, never needs the APK) - phone: the computer loads the APK once
    because the phone asks for it, checks it, and hands it on. The phone has no route over relays (switched off)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        rel, cls.sha = release(cls.folder, update.PART + 4321)
        pub = {"update_pub": RELEASE.id, "update_start": {RELEASE.id: "release"}, "update_part_wait_s": 3, "update_over_relays": False}
        lis = lambda p: [{"host": "127.0.0.1", "port": p, "kind": "wifi"}]   # noqa: E731
        cls.holder = Node(make_config(cls.folder, "Holder", 18795, listen=lis(18785), update_dir=rel, update_platform="windows", **pub))
        cls.mid = Node(make_config(cls.folder, "Ultrabook", 18796, listen=lis(18786), connect=lis(18785), update_platform="linux", **pub))
        cls.phone = Node(make_config(cls.folder, "Phone", 18797, connect=lis(18786), update_platform="android", **pub))
        cls.holder.updates.app, cls.mid.updates.app, cls.phone.updates.app = 60, 60, 54
        for n in (cls.holder, cls.mid, cls.phone):
            n.start()

    @classmethod
    def tearDownClass(cls):
        for n in (cls.holder, cls.mid, cls.phone):
            n.running = False
        time.sleep(0.3)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_the_laptop_carries_the_apk_to_the_phone(self):
        self.assertTrue(wait(lambda: self.phone.links and len(self.mid.links) == 2, 15))
        self.assertNotIn(self.holder.signing_key.id, self.phone.links)   # no direct way holder - phone
        self.phone.update_check()
        self.assertTrue(wait(lambda: self.phone.updates.state()["downloaded"], 60), self.phone.updates.error)
        self.assertEqual(update.UpdateState._sha(self.phone.updates.apk_path), self.sha)
        held = self.mid.updates.local_file("android")
        self.assertTrue(held and held.endswith("byte-android-60.apk"))   # checked and kept for the next phone
        self.assertTrue(any("handed on" in e.get("text", "") for e in self.mid.events))

    def test_a_wrong_file_is_never_kept_for_others(self):
        s = update.UpdateState(None, RELEASE.id, app=60, platform="linux")
        s.offer(self.holder.updates.manifest)
        d = tempfile.mkdtemp()
        bad = os.path.join(d, "byte-android-60.apk.mesh")
        with open(bad, "wb") as f:
            f.write(b"\0" * (update.PART + 4321))
        self.assertIsNone(s.keep_for_others(bad, "android"))
        self.assertEqual(os.listdir(d), [])
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
