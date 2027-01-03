"""BYTE Live as a stream: pictures AND sound, not one picture per round trip (mesh/livestream.py «Stream», docs/LIVE.md;
task 2b3b, 1.1.2027). Owner -Wi-Fi- Relay -Wi-Fi- Getter.
- a video channel: the camera publishes 20 pictures a second plus a sound piece every 250 ms; the getter's node pulls
  as usual and gets (nearly) every picture and EVERY sound piece byte for byte, in order, with the owner's time; the frame
  rate it sees is the camera's (> 10/s), not 1/round trip; the getter paid, the relay relayed, the owner earned;
- the app's player interface `/api/live/media` hands the pieces after a number, a new player starts with the last second;
- a viewer up to 0.192 (no `media` in the request) still gets the newest picture only, byte for byte;
- a small budget or a viewer far behind: the newest picture and all fresh sound, older pictures skipped;
- sound only goes into a video or sound channel; a sound-only channel (kind audio) works; the ring forgets old pieces.

python -m pytest -q tests/test_live_media.py
"""
import base64
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import livestream  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402


def wait(cond, secs=30):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.1)
    return False


def jpeg(i, n=6000):
    return b"\xff\xd8" + i.to_bytes(4, "big") + os.urandom(n) + b"\xff\xd9"


def webm(i, n=3000):
    return b"\x1a\x45\xdf\xa3" + i.to_bytes(4, "big") + os.urandom(n)


class _Key:
    id = "ab" * 32


class _FakeNode:
    """Enough of a node for the owner side (publish, serve) without a network."""
    def __init__(self, d):
        self.data_dir, self.signing_key, self.name, self.topo = d, _Key(), "Fake", {}

    def may_talk(self, _):
        return True


class MediaRing(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.L = livestream.LiveStreams(_FakeNode(self.d))

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_old_viewer_gets_newest_picture_only(self):
        self.L.set_channel({"channel": "camera", "kind": "video", "who": "anyone", "on": True})
        pics = [jpeg(i) for i in range(5)]
        for p in pics:
            self.L.publish({"channel": "camera", "blob": base64.b64encode(p).decode()})
        self.L.publish({"channel": "camera", "audio": base64.b64encode(webm(1)).decode(), "dur_ms": 250})
        head, raw = self.L.serve({"kind": "live", "channels": {"camera": 0}}, None, False)   # a 0.192 viewer
        h = head["channels"][0]
        self.assertNotIn("media", h)
        self.assertEqual(raw, pics[-1], "the newest picture, nothing else (an old viewer reads it as ONE JPEG)")
        self.assertEqual(h["frame_len"], len(pics[-1]))

    def test_new_viewer_gets_every_piece_in_order(self):
        self.L.set_channel({"channel": "camera", "kind": "video", "who": "anyone", "on": True})
        sent = []
        for i in range(8):
            p = jpeg(i)
            self.L.publish({"channel": "camera", "blob": "data:image/jpeg;base64," + base64.b64encode(p).decode()})
            sent.append(("v", p))
            if i % 2:
                a = webm(i)
                self.L.publish({"channel": "camera", "audio": "data:audio/webm;codecs=opus;base64," + base64.b64encode(a).decode(), "dur_ms": 500})
                sent.append(("a", a))
        head, raw = self.L.serve({"kind": "live", "channels": {"camera": 0}, "media": 1, "budget": 10 ** 6}, None, False)
        h = head["channels"][0]
        self.assertEqual(h["frame_len"], len(raw))
        pos, got = 0, []
        for m in h["media"]:
            got.append((m["tr"], raw[pos:pos + m["len"]]))
            pos += m["len"]
        self.assertEqual(got, sent, "every picture and sound piece, byte for byte, in order")
        self.assertEqual({m["mime"] for m in h["media"]}, {"image/jpeg", "audio/webm"})
        self.assertEqual(h["frame_seq"], max(m["seq"] for m in h["media"] if m["tr"] == "v"))
        # since = the last seq: nothing new, no bytes
        head2, raw2 = self.L.serve({"kind": "live", "channels": {"camera": h["seq"]}, "media": 1}, None, False)
        self.assertEqual((head2["channels"][0]["media"], raw2), ([], b""))

    def test_small_budget_keeps_sound_and_the_newest_picture(self):
        self.L.set_channel({"channel": "camera", "kind": "video", "who": "anyone", "on": True})
        for i in range(10):
            self.L.publish({"channel": "camera", "blob": base64.b64encode(jpeg(i, 20_000)).decode()})
        snd = webm(7)
        self.L.publish({"channel": "camera", "audio": base64.b64encode(snd).decode(), "dur_ms": 250})
        last = jpeg(99, 20_000)
        self.L.publish({"channel": "camera", "blob": base64.b64encode(last).decode()})
        head, raw = self.L.serve({"kind": "live", "channel": "camera", "since": 0, "media": 1, "budget": 50_000}, None, False)
        tr = [m["tr"] for m in head["media"]]
        self.assertEqual(tr.count("a"), 1, "the sound piece always comes along")
        self.assertLessEqual(len(raw), 50_000 + 20_100, "within the budget (the newest picture always)")
        self.assertTrue(raw.endswith(last), "the newest picture is in the reply")
        self.assertLess(tr.count("v"), 11, "older pictures skipped")
        # pictures older than LATE_VIDEO_S are not sent any more (a viewer far behind gets the newest)
        c = self.L.out["camera"]
        for m in c["media"]:
            if m["tr"] == "v" and m["seq"] < 5:
                m["t"] -= 10
        head, _ = self.L.serve({"kind": "live", "channel": "camera", "since": 0, "media": 1, "budget": 10 ** 7}, None, False)
        self.assertFalse([m for m in head["media"] if m["tr"] == "v" and m["seq"] < 5])

    def test_sound_channels_and_limits(self):
        self.L.set_channel({"channel": "battery", "kind": "sensor", "on": True})
        with self.assertRaises(ValueError):
            self.L.publish({"channel": "battery", "audio": base64.b64encode(webm(1)).decode()})
        v = self.L.set_channel({"channel": "sound", "kind": "audio", "title": "Sound", "on": True})
        self.assertEqual((v["kind"], v["who"]), ("audio", "contacts"), "sound is contacts only from the factory")
        self.L.publish({"channel": "sound", "audio": base64.b64encode(webm(2)).decode(), "audio_mime": "audio/ogg;codecs=opus", "dur_ms": 1000})
        self.assertEqual(self.L.out["sound"]["media"][-1]["mime"], "audio/ogg")
        self.assertEqual(self.L.view_channel(self.L.out["sound"])["sound_pieces"], 1)
        with self.assertRaises(ValueError):
            self.L.publish({"channel": "sound", "audio": base64.b64encode(os.urandom(livestream.MAX_AUDIO + 1)).decode()})
        head, raw = self.L.serve({"kind": "live", "channel": "sound", "since": 0, "media": 1}, "cd" * 32, True)
        self.assertEqual([m["tr"] for m in head["media"]], ["a"])
        self.assertEqual(self.L.offer()[-1]["kind"], "audio", "the offer says what the channel is")
        # the ring forgets pieces older than MEDIA_KEEP_S
        c = self.L.out["sound"]
        c["media"][0]["t"] -= livestream.MEDIA_KEEP_S + 1
        self.L.publish({"channel": "sound", "audio": base64.b64encode(webm(3)).decode(), "dur_ms": 1000})
        self.assertEqual(len(c["media"]), 1)
        self.assertEqual(c["media_bytes"], len(c["media"][0]["blob"]))
        # off: nothing stays
        self.L.set_channel({"channel": "sound", "on": False})
        self.assertEqual((len(c["media"]), c["media_bytes"]), (0, 0))


class Stream(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        off = {"on": False, "allowed": ["wifi", "lan"]}
        crawl = {"first_s": 3600}
        ow = make_config(o, "Owner", 19210, price=100, listen=[{"host": "127.0.0.1", "port": 19211, "kind": "wifi"}],
                         nearby=off, crawler=crawl)
        re_ = make_config(o, "Relay", 19212, price=100, connect=[{"host": "127.0.0.1", "port": 19211, "kind": "wifi"}],
                          listen=[{"host": "127.0.0.1", "port": 19213, "kind": "wifi"}], nearby=off, crawler=crawl)
        ge = make_config(o, "Getter", 19214, price=100, connect=[{"host": "127.0.0.1", "port": 19213, "kind": "wifi"}],
                         nearby=off, crawler=crawl)
        cls.k = {n: Node(p) for n, p in (("Owner", ow), ("Relay", re_), ("Getter", ge))}
        g = create_genesis("BYTE-live-media-test", [[x.account.id, 5_000_000_000] for x in cls.k.values()])   # 2 BYTE per byte (relay + owner) for about 1 MB
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)
            x.online = True
            x.start()
        G = cls.k["Getter"]
        assert wait(lambda: len(G.topo) >= 3 and all(l.kbit for l in G.links.values()), 40), "topology"

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            x.live.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_stream_pictures_and_sound_over_a_relay(self):
        O, R, G = (self.k[n] for n in ("Owner", "Relay", "Getter"))
        O.live.set_channel({"channel": "camera", "kind": "video", "title": "Camera", "who": "anyone", "wage": 100, "on": True})
        key = O.signing_key.id + "/camera"
        self.assertTrue(wait(lambda: any(a["key"] == key for a in G.live.available()), 20), "the channel shows in the network")
        G.live.watch({"node": O.signing_key.id, "channel": "camera", "on": True})
        relayed0 = R.counters["relayed_bytes"]
        self.assertTrue(wait(lambda: G.live.inc[key]["state"] == "live", 20), G.live.view_sub(G.live.inc[key]))
        pics, snd = [], []
        t0 = time.time()
        for i in range(60):   # 3 s of camera: 20 pictures a second, a sound piece every 250 ms
            p = jpeg(i)
            pics.append(p)
            O.live.publish({"channel": "camera", "blob": base64.b64encode(p).decode()})
            if i % 5 == 4:
                a = webm(i)
                snd.append(a)
                O.live.publish({"channel": "camera", "audio": base64.b64encode(a).decode(), "audio_mime": "audio/webm;codecs=opus", "dur_ms": 250})
            time.sleep(max(0, t0 + (i + 1) * 0.05 - time.time()))
        self.assertTrue(wait(lambda: G.live.view_sub(G.live.inc[key])["audio_bytes"] >= sum(map(len, snd)), 15))
        s = G.live.inc[key]
        got_v = [m["blob"] for m in s["media"] if m["tr"] == "v"]
        got_a = [m["blob"] for m in s["media"] if m["tr"] == "a"]
        self.assertEqual(got_a, snd, "every sound piece, byte for byte, in order")
        self.assertTrue(set(got_v) <= set(pics))
        self.assertGreaterEqual(len(got_v), 45, f"nearly every picture arrived ({len(got_v)} of 60)")
        self.assertEqual(got_v, sorted(got_v, key=pics.index), "pictures in order")
        v = G.live.view_sub(s)
        print(f"\n  stream over 1 relay: {len(got_v)}/60 pictures, {len(got_a)}/{len(snd)} sound pieces, {v['fps']} pictures/s,"
              f" {v['kbit']} kbit/s, rtt {v['rtt_ms']} ms, lag {v['lag_ms']} ms, {v['bytes']} B, paid {v['cost']:.0f} BYTE, {v['pulls']} pulls")
        self.assertGreater(v["fps"], 10, "the frame rate is the camera's, not one picture per round trip")
        self.assertTrue(v["sound"])
        self.assertAlmostEqual(v["sound_s"], len(snd) * 0.25, places=2)
        self.assertGreater(v["cost"], 0, "the getter pays")
        self.assertGreater(R.counters["relayed_bytes"] - relayed0, 60 * 6000 * 0.7, "the bytes went over the relay")
        self.assertEqual(v["relays"], 1)
        mine = O.live.view_channel(O.live.out["camera"])
        self.assertGreater(mine["earned"], 0, "the owner earned its rate")
        self.assertEqual(mine["sound_pieces"], len(snd))
        # the app's player: a new player starts with the last second, then gets the pieces after its number
        r = G.live.api("POST", "/api/live/media", {"node": O.signing_key.id, "channel": "camera", "since": 0})
        self.assertTrue(r["items"])
        self.assertLessEqual(r["items"][-1]["t"] - r["items"][0]["t"], 2.01)
        self.assertEqual(base64.b64decode(r["items"][-1]["b64"]), s["media"][-1]["blob"])
        n = r["n"]
        p = jpeg(500)
        O.live.publish({"channel": "camera", "blob": base64.b64encode(p).decode()})
        self.assertTrue(wait(lambda: G.live.inc[key]["mseq"] > n, 10))
        r2 = G.live.api("POST", "/api/live/media", {"node": O.signing_key.id, "channel": "camera", "since": n})
        self.assertEqual([base64.b64decode(x["b64"]) for x in r2["items"]], [p], "only what came after its number")
        self.assertIn(r2["items"][0]["mime"], ("image/jpeg",))
        G.live.watch({"node": O.signing_key.id, "channel": "camera", "on": False})


if __name__ == "__main__":
    unittest.main()
