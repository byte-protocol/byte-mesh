"""BYTE calls (mesh/call): real nodes on 127.0.0.1, voice from WAV files, nothing on a loudspeaker or microphone.

- direct call: invite, ringing, accept, voice both ways (the callee echoes), delay measured, mute, hang up;
- call over a relay: the relay forwards bytes it cannot read (end-to-end key);
- busy, decline, not reachable;
- the way changes during the call (Wi-Fi off, the same neighbour comes back over Bluetooth): the call goes on;
- ADPCM when one side has no Opus; codec round trip;
- a lost hangup / cancel / decline still ends the call on both sides within seconds (the ended side answers late frames).

python -I -X utf8 -m unittest tests.test_calls -v
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import nearby  # noqa: E402
from mesh.call import audio as audiomod, calls as callsmod, codec, measure  # noqa: E402
from mesh.node import Node  # noqa: E402

ALL_WAYS = [w for w in nearby.WAYS if w != "laser"]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait(cond, secs=15, step=0.1):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(step)
    return False


class CallMesh(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-call-")
        self.nodes = []
        self.src = os.path.join(self.folder, "source.wav")
        measure.make(self.src, 10)

    def tearDown(self):
        for n in self.nodes:
            n.running = False
            n.calls.running = False
            if n.calls.call:
                n.calls.hangup()
            for l in list(n.links.values()):
                l.close()
        time.sleep(0.3)
        shutil.rmtree(self.folder, ignore_errors=True)

    def node(self, name, audio=None):
        c = {"name": name, "data_dir": os.path.join(self.folder, name), "join_key": "44" * 32, "token": "t", "pause_relay": False, "markup": 0,
             "app_port": free_port(), "price": 0, "listen": [], "connect": [], "nearby": {"interval": 1, "allowed": ALL_WAYS},
             "contacts_only": False,   # call mechanics; the contact gate: tests/test_contacts.py
             "privacy": {"relays": 0},   # routes as such: the Relays default is 3 since 14.12. (tests/test_privacy.py tests it)
             }
        p = os.path.join(self.folder, name + ".json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(c, f)
        n = Node(p)
        n.nearby.drivers = {w: nearby.ExternalDriver(w) for w in ALL_WAYS}
        if audio:
            n.calls.audio_factory = audio
        self.nodes.append(n)
        return n

    def link(self, a, b, kind="wifi"):
        port = free_port()
        b.cfg["listen"].append({"host": "127.0.0.1", "port": port, "kind": kind})
        a.cfg["connect"].append({"host": "127.0.0.1", "port": port, "kind": kind})

    def start(self):
        for n in self.nodes:
            n.online = True
            n.start()

    def known(self, a, b):
        return wait(lambda: b.signing_key.id in a.topo and a.calls.route_to(b.signing_key.id), 20)

    def file_audio(self, rec):
        return lambda role: audiomod.FileAudio(self.src, rec)

    # ----------------------------------------------------------------
    def test_direct_call_echo_delay_mute_hangup(self):
        rec = os.path.join(self.folder, "rec.wav")
        a = self.node("PC", self.file_audio(rec))
        b = self.node("Ultrabook", lambda role: audiomod.LoopAudio())
        self.link(a, b, "wifi")
        self.start()
        self.assertTrue(self.known(a, b))
        st = a.calls.start(b.signing_key.id)
        # the answer «ringing» can arrive before start() returns on a fast link (night shift 15.12., task 096e: red at random)
        self.assertIn(st["call"]["state"], ("calling", "ringing"))
        self.assertTrue(wait(lambda: b.calls.call and b.calls.call.state == "incoming"))
        self.assertEqual(b.calls.call.peer_name, "PC")
        self.assertTrue(wait(lambda: a.calls.call.state == "ringing"))
        b.calls.accept()
        self.assertTrue(wait(lambda: a.calls.call and a.calls.call.state == "active"))
        time.sleep(5)
        info = a.calls.state()["call"]
        self.assertEqual(info["way"], "wifi")
        self.assertEqual(info["hops"], 1)
        self.assertIsNotNone(info["rtt_ms"])
        self.assertGreater(b.calls.call.jitter.received, 100)
        a.calls.mute(True)
        self.assertTrue(wait(lambda: b.calls.call.peer_muted))
        a.calls.hangup()
        self.assertTrue(wait(lambda: b.calls.call is None and b.calls.last.reason == "the other side hung up"))
        d = measure.delays(self.src, rec)
        s = measure.summary(d)
        print("\ndirect call over wifi (127.0.0.1):", s, "codec", info["codec"], "rtt", info["rtt_ms"], "ms")
        self.assertGreaterEqual(s["clicks"], 3)
        self.assertLess(s["median_ms"], 600)

    def test_call_over_relay_end_to_end(self):
        rec = os.path.join(self.folder, "rec.wav")
        a = self.node("A", self.file_audio(rec))
        r = self.node("Relay")
        c = self.node("C", lambda role: audiomod.LoopAudio())
        self.link(a, r, "wifi")
        self.link(r, c, "bluetooth")
        seen = []
        orig = r.calls.on_message

        def spy(l, header, raw):
            seen.append((header.get("type"), raw))
            return orig(l, header, raw)
        r.calls.on_message = spy
        self.start()
        self.assertTrue(self.known(a, c))
        a.calls.start(c.signing_key.id)
        self.assertTrue(wait(lambda: c.calls.call and c.calls.call.state == "incoming"))
        c.calls.accept()
        self.assertTrue(wait(lambda: a.calls.call and a.calls.call.state == "active"))
        time.sleep(4)
        info = a.calls.state()["call"]
        self.assertEqual(info["hops"], 2)
        self.assertEqual(info["profile"], "mid")   # Bluetooth on the way: lower bit rate, longer packets
        self.assertIsNone(r.calls.call)
        self.assertIn(a.calls.call.cid, r.calls.circuits)
        media = [raw for t, raw in seen if t == "call_med"]
        self.assertGreater(len(media), 20)
        self.assertFalse(any(b"RIFF" in m for m in media))
        a.calls.hangup()
        s = measure.summary(measure.delays(self.src, rec))
        print("\ncall over a relay (wifi + bluetooth):", s, "rtt", info["rtt_ms"], "ms")
        self.assertGreaterEqual(s["clicks"], 2)

    def test_busy_decline_unreachable(self):
        a, b, c = self.node("A"), self.node("B"), self.node("C")
        self.link(a, b)
        self.link(c, b)
        self.start()
        self.assertTrue(self.known(a, b) and self.known(c, b))
        a.calls.start(b.signing_key.id)
        self.assertTrue(wait(lambda: b.calls.call and b.calls.call.state == "incoming"))
        c.calls.start(b.signing_key.id)   # B already rings for A: C hears "busy"
        self.assertTrue(wait(lambda: c.calls.last and c.calls.last.reason == "busy"))
        b.calls.decline()
        self.assertTrue(wait(lambda: a.calls.last and a.calls.last.reason == "declined"))
        with self.assertRaises(ValueError):
            a.calls.start("nobody-here")
        # an old node that does not know calls: no ringing -> "not reachable"
        b.calls.on_message = lambda *x: None
        with mock.patch.object(callsmod, "REACH_TIMEOUT_S", 1):
            a.calls.start(b.signing_key.id)
            self.assertTrue(wait(lambda: a.calls.last and a.calls.last.reason == "not reachable", 6))

    def test_lost_hangup_ends_both_sides(self):
        """owner 14.12. 20:58: hanging up must end the call on BOTH devices, also if the hangup frame gets lost."""
        rec = os.path.join(self.folder, "rec.raw")
        a, b = self.node("A", self.file_audio(rec)), self.node("B", self.file_audio(rec))
        self.link(a, b)
        self.start()
        self.assertTrue(self.known(a, b) and self.known(b, a))

        def lose_first(s, op):   # the first frame of this kind gets lost on the way (link hiccup)
            orig, drop = s.ctl, [1]
            s.ctl = lambda o, **kw: (drop.pop() and False) if o == op and drop else orig(o, **kw)

        for caller, callee, quitter in ((a, b, a), (a, b, b), (b, a, a), (b, a, b)):
            caller.calls.start(callee.signing_key.id)
            self.assertTrue(wait(lambda: callee.calls.call and callee.calls.call.state == "incoming"))
            callee.calls.accept()
            self.assertTrue(wait(lambda: caller.calls.call and caller.calls.call.state == "active"))
            other = b if quitter is a else a
            lose_first(quitter.calls.call, "hangup")
            quitter.calls.hangup()
            self.assertIsNone(quitter.calls.call)
            self.assertTrue(wait(lambda: other.calls.call is None, 3, 0.02), "the other side still in the call")
            self.assertEqual(other.calls.last.reason, "the other side hung up")
            time.sleep(0.6)
        # ringing: the cancel of the caller / the decline of the callee gets lost
        a.calls.start(b.signing_key.id)
        self.assertTrue(wait(lambda: b.calls.call and b.calls.call.state == "incoming"))
        self.assertTrue(wait(lambda: a.calls.call and a.calls.call.state == "ringing"))
        lose_first(a.calls.call, "hangup")
        a.calls.hangup()
        self.assertTrue(wait(lambda: b.calls.call is None, 5, 0.05), "B still rings after A cancelled")
        self.assertEqual(b.calls.last.reason, "cancelled")
        time.sleep(0.6)
        a.calls.start(b.signing_key.id)
        self.assertTrue(wait(lambda: b.calls.call and b.calls.call.state == "incoming"))
        self.assertTrue(wait(lambda: a.calls.call and a.calls.call.state == "ringing"))
        lose_first(b.calls.call, "decline")
        b.calls.decline()
        self.assertTrue(wait(lambda: a.calls.call is None, 5, 0.05), "A still rings after B declined")
        self.assertEqual(a.calls.last.reason, "declined")

    def test_way_changes_during_call(self):
        rec = os.path.join(self.folder, "rec.wav")
        a = self.node("PC", self.file_audio(rec))
        b = self.node("Ultrabook", lambda role: audiomod.LoopAudio())
        self.link(a, b, "wifi")
        self.link(a, b, "bluetooth")
        self.start()
        self.assertTrue(wait(lambda: b.signing_key.id in a.links))
        self.assertTrue(self.known(a, b))
        a.calls.start(b.signing_key.id)
        self.assertTrue(wait(lambda: b.calls.call and b.calls.call.state == "incoming"))
        b.calls.accept()
        self.assertTrue(wait(lambda: a.calls.call and a.calls.call.state == "active"))
        time.sleep(2)
        first = a.calls.call.way
        other = "bluetooth" if first == "wifi" else "wifi"
        n_before = b.calls.call.jitter.received
        a.nearby.set_allowed([w for w in ALL_WAYS if nearby.WAYS[w][1] != first])   # the owner switches that way off
        l = a.links.get(b.signing_key.id)   # switching the way off closes its link by itself (ways really off)
        if l and l.kind == first:
            l.close()
        self.assertTrue(wait(lambda: a.calls.call and a.calls.call.way == other, 25))
        time.sleep(3)
        self.assertEqual(a.calls.call.state, "active")
        self.assertGreater(b.calls.call.jitter.received, n_before + 50)
        print(f"\nway change {first} -> {other}: profile", a.calls.call.profile)
        a.calls.hangup()

    def test_adpcm_when_no_opus(self):
        rec = os.path.join(self.folder, "rec.wav")
        a = self.node("A", self.file_audio(rec))
        b = self.node("B", lambda role: audiomod.LoopAudio())
        self.link(a, b)
        self.start()
        self.assertTrue(self.known(a, b))
        with mock.patch.object(codec, "available", lambda: ["adpcm"]):
            a.calls.start(b.signing_key.id)
            self.assertTrue(wait(lambda: b.calls.call and b.calls.call.state == "incoming"))
        self.assertEqual(b.calls.call.codec, "adpcm")
        b.calls.accept()
        self.assertTrue(wait(lambda: a.calls.call and a.calls.call.state == "active"))
        time.sleep(4)
        a.calls.hangup()
        self.assertGreaterEqual(measure.summary(measure.delays(self.src, rec))["clicks"], 2)


class Codec(unittest.TestCase):
    def test_round_trip_every_profile(self):
        import array
        import math
        pcm = array.array("h", [int(8000 * math.sin(2 * math.pi * 440 * i / 16000)) for i in range(960)]).tobytes()
        for name in codec.available():
            for prof in codec.PROFILES:
                e, d = codec.encoder(name), codec.decoder(name)
                p = e.encode(pcm, prof)
                out = d.decode(p[1:] if name == "opus" else p, 960)
                self.assertEqual(len(out), 1920, (name, prof))
                self.assertGreater(max(array.array("h", out)), 2000, (name, prof))
        self.assertEqual(codec.profile_for(None, "wifi"), "wide")
        self.assertEqual(codec.profile_for(None, "bluetooth"), "mid")
        self.assertEqual(codec.profile_for(50, "wifi"), "low")

    def test_jitter_bursts_keep_voice(self):
        """A phone hotspot delivers in bursts (5 packets every 100 ms): nothing may be lost or dropped for good."""
        from mesh.call.jitter import Jitter
        t = [0.0]
        j = Jitter(clock=lambda: t[0])
        seq, got = 0, 0
        for tick in range(500):               # 10 s in 20 ms steps
            t[0] = tick * 0.02
            if tick % 5 == 0:
                for _ in range(5):
                    j.put(seq, 1, tick * 20, b"x")
                    seq += 1
            f = j.pop()
            if f not in ("wait", None):
                got += 1
        self.assertEqual(j.lost, 0)
        self.assertLess(j.dropped, 10)
        self.assertGreater(got, 470)


if __name__ == "__main__":
    unittest.main()
