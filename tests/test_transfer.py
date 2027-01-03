"""Common transfer layer (mesh/transfer.py, docs/TRANSFER.md): pieces with checksum, resume after a break instead of from
zero, several sources taking turns, whole-file check at the end; and the update over relays when no neighbour holds it
(owner 15.12.2026: Phone A hung at 0.44 behind a hotspot hub that did not hold the file)."""
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from mesh import pricing, transfer, update  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402
from test_mesh import make_config  # noqa: E402

RELEASE = SigningKey()


def wait(cond, t=30):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.2)
    return False


class Pieces(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.data = os.urandom(10 * 1000 + 7)
        self.src = os.path.join(self.d, "src.bin")
        with open(self.src, "wb") as f:
            f.write(self.data)
        self.sha = hashlib.sha256(self.data).hexdigest()
        self.final = os.path.join(self.d, "in", "file.bin")

    def fetch_ok(self, k, i):
        return transfer.piece_reply(self.src, i, 1000)

    def test_resume_after_a_break_asks_only_the_missing_pieces(self):
        pf = transfer.PieceFile(self.final, len(self.data), self.sha, 1000)
        asked = []

        def breaks(k, i):
            asked.append(i)
            if i == 4:
                raise OSError("link gone")
            return self.fetch_ok(k, i)
        src = transfer.Sources()
        self.assertFalse(transfer.pull(pf, src, lambda: ["a"], breaks))
        self.assertEqual(pf.got(), 4000)
        # a restart: a new PieceFile on the same path keeps the four pieces
        pf2 = transfer.PieceFile(self.final, len(self.data), self.sha, 1000)
        self.assertEqual(pf2.missing(), list(range(4, 11)))
        asked.clear()
        self.assertTrue(transfer.pull(pf2, transfer.Sources(), lambda: ["a"], lambda k, i: (asked.append(i), self.fetch_ok(k, i))[1]))
        self.assertEqual(asked, list(range(4, 11)))
        self.assertEqual(open(pf2.finish(), "rb").read(), self.data)
        self.assertFalse(os.path.exists(self.final + ".part.json"))

    def test_sources_take_turns_and_continue_at_the_same_piece(self):
        pf = transfer.PieceFile(self.final, len(self.data), self.sha, 1000)
        by = {}

        def fetch(k, i):
            if k == "a" and i >= 3:
                return None   # source a has gone away after three pieces
            by[i] = k
            return self.fetch_ok(k, i)
        self.assertTrue(transfer.pull(pf, transfer.Sources(), lambda: ["a", "b"], fetch))
        self.assertEqual([by[i] for i in range(3)], ["a"] * 3)
        self.assertTrue(all(by[i] == "b" for i in range(3, 11)))
        self.assertEqual(open(pf.finish(), "rb").read(), self.data)

    def test_damaged_piece_is_not_written(self):
        pf = transfer.PieceFile(self.final, len(self.data), self.sha, 1000)
        raw, h = self.fetch_ok("a", 0)
        self.assertFalse(pf.put(0, b"x" + raw[1:], h))   # checksum of the piece does not match
        self.assertFalse(pf.put(0, raw[:-1]))            # wrong length
        self.assertTrue(pf.put(0, raw, h))
        self.assertEqual(pf.got(), 1000)

    def test_wrong_whole_file_is_deleted(self):
        pf = transfer.PieceFile(self.final, len(self.data), "0" * 64, 1000)
        self.assertTrue(transfer.pull(pf, transfer.Sources(), lambda: ["a"], self.fetch_ok))
        self.assertIsNone(pf.finish())
        self.assertFalse(os.path.exists(pf.part))
        self.assertFalse(os.path.exists(self.final))

    def test_failed_source_rests(self):
        s = transfer.Sources()
        s.fail("a")
        self.assertEqual(s.order(["a", "b"]), ["b"])
        s.ok("b")
        self.assertEqual(s.order(["b"]), ["b"])


class UpdateOverRelays(unittest.TestCase):
    """Phone - Hub - Holder: the phone is linked only to the hub (as behind a hotspot hub), the hub does not hold the APK
    (it is a desktop), the phone loads the APK over the hub as a relay from the holder, piece by piece."""

    @classmethod
    def setUpClass(cls):
        o = cls.folder = tempfile.mkdtemp()
        rel = os.path.join(o, "release")
        os.makedirs(rel)
        ap = os.path.join(rel, "byte-android-2.apk")
        with open(ap, "wb") as f:
            f.write(os.urandom(2 * update.PART + 99))
        files = {"android": {"url": os.path.basename(ap), "sha256": hashlib.sha256(open(ap, "rb").read()).hexdigest(),
                             "size": os.path.getsize(ap)}}
        cls.sha = files["android"]["sha256"]
        with open(os.path.join(rel, "byte-update.json"), "w") as f:
            json.dump(update.sign_manifest(RELEASE, 9, 1, 1, 2, files=files), f)
        pub = {"update_pub": RELEASE.id, "update_start": {RELEASE.id: "release"}, "update_part_wait_s": 5}
        lis = lambda p: [{"host": "127.0.0.1", "port": p, "kind": "wifi"}]   # noqa: E731
        cls.holder = Node(make_config(o, "Holder", 18795, listen=lis(18775), update_dir=rel, update_platform="windows", **pub))
        cls.hub = Node(make_config(o, "Hub", 18796, listen=lis(18776), connect=lis(18775), update_platform="windows",
                                   relay_free=True, update_seed=False, **pub))   # a free relay: the phone in the test has no
        # balance; update_seed off = a hub before 0.58 that does not hand files on (Phone A Phone F at 0.57, 15.12.)
        # the phone keeps the factory Relays setting (3): a network of three has no route with 3 relays, the update must
        # come all the same (Phone A at 0.58 behind the Phone F hotspot, 15.12., task f678)
        cls.phone = Node(make_config(o, "Phone", 18797, connect=lis(18776), update_platform="android",
                                     privacy={"relays": 3}, **pub))
        cls.holder.updates.app = 2
        cls.hub.updates.app = 2
        cls.phone.updates.app = 1
        for n in (cls.holder, cls.hub, cls.phone):
            n.start()

    @classmethod
    def tearDownClass(cls):
        for n in (cls.holder, cls.hub, cls.phone):
            n.running = False

    def test_phone_gets_the_apk_over_the_relay(self):
        ok = wait(lambda: self.phone.updates.state()["downloaded"], 90)
        self.assertTrue(ok, self.phone.updates.error)
        self.assertEqual(update.UpdateState._sha(self.phone.updates.apk_path), self.sha)
        self.assertNotIn(self.holder.signing_key.id, self.phone.links)   # never a direct link to the holder
        self.assertTrue(any("loaded over BYTE" in json.dumps(e) for e in self.phone.events))

    def test_label_never_carries_a_strangers_name(self):
        lab = self.phone.upd_source_label(self.holder.signing_key.id)
        self.assertEqual(lab, {"via": "other"})


class UpdateBalanceTooSmall(unittest.TestCase):
    """No credit: a phone whose balance does not cover one piece over the relays must say so, not show «Loading» for ever
    (Phone A at 0.60, 30 102 BYTE for a 22 MB APK at 1.01 BYTE per byte over the Phone F hotspot, 15.12., task 605f)."""

    def test_the_reason_reaches_the_app(self):
        o = tempfile.mkdtemp()
        n = Node(make_config(o, "Poor", 18798, update_platform="android", update_pub=RELEASE.id, update_start={RELEASE.id: "release"}))
        files = {"android": {"url": "byte-android-2.apk", "sha256": "0" * 64, "size": 22_000_000}}
        self.assertTrue(n.updates.offer(update.sign_manifest(RELEASE, 9, 1, 1, 2, files=files)))
        n.updates.app = 1
        n.routes_for = lambda *a, **k: {"chosen": {"hops": ["hub", "holder"], "rate": 101 * pricing.RATE_BASE // 100}}
        n.topo = {"hub": {"price": 101 * pricing.RATE_BASE // 100}, "holder": {}}

        def broke(*a, **k):
            raise ValueError("Balance is not enough for this request (no credit): ...")
        n.request = broke
        with self.assertRaises(ValueError):
            n._upd_fetch_relay("holder", 9, "android", 0)
        self.assertIn("22220000.00 BYTE", n.updates.error)
        n.updates.error = None
        with self.assertRaises(ValueError):   # a file only handed on (seed) leaves the own update state alone
            n._upd_fetch_relay("holder", 9, "android", 0, own=False)
        self.assertIsNone(n.updates.error)


if __name__ == "__main__":
    unittest.main()
