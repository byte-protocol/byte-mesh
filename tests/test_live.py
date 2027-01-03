"""BYTE Live: a source becomes a named channel that others fetch and pay for per byte (mesh/livestream.py, docs/LIVE.md,
owner 14.12.2026 18:24). Owner -Wi-Fi- Relay -Wi-Fi- Getter, and Other at the relay (not a contact of the owner).
- a sensor channel: the owner publishes values, the getter watches and receives them in order; the relay earned 1:1,
  the owner earned its channel rate, the getter paid for both; the channel shows in the topology (available) with price;
- a free channel (wage 0): the owner takes nothing, the relay still earns;
- «contacts» channel (gps from the factory): Other is refused, the accepted contact gets the values;
- a video channel: the newest frame arrives as bytes, a pull without a new frame carries no picture, the line is measured;
- off: a pull of a switched-off channel is refused; a viewer sees the viewer count and the kbit hint (demand).

python -m unittest tests.test_live -v
"""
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
        time.sleep(0.2)
    return False


class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = o = tempfile.mkdtemp()
        off = {"on": False, "allowed": ["wifi", "lan"]}
        crawl = {"first_s": 3600}
        ow = make_config(o, "Owner", 18980, price=100, listen=[{"host": "127.0.0.1", "port": 18981, "kind": "wifi"}],
                         nearby=off, crawler=crawl, contacts_only=True)
        re_ = make_config(o, "Relay", 18982, price=100, connect=[{"host": "127.0.0.1", "port": 18981, "kind": "wifi"}],
                          listen=[{"host": "127.0.0.1", "port": 18983, "kind": "wifi"}], nearby=off, crawler=crawl)
        ge = make_config(o, "Getter", 18984, price=100, connect=[{"host": "127.0.0.1", "port": 18983, "kind": "wifi"}],
                         nearby=off, crawler=crawl)
        ot = make_config(o, "Other", 18986, price=100, connect=[{"host": "127.0.0.1", "port": 18983, "kind": "wifi"}],
                         nearby=off, crawler=crawl)
        cls.k = {n: Node(p) for n, p in (("Owner", ow), ("Relay", re_), ("Getter", ge), ("Other", ot))}
        g = create_genesis("BYTE-live-test", [[x.account.id, 50_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        G = cls.k["Getter"]
        assert wait(lambda: len(G.topo) >= 4 and all(l.kbit for l in G.links.values()), 40), "topology"
        # Getter is a contact of the owner (the yes was given), Other is not
        cls.k["Owner"].contact_book.request_in(G.signing_key.id, "Getter", "", auto=True)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            x.live.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def _seen(self, node, channel):
        """Wait until the getter's topology carries the owner's channel (a new signed offer travelled)."""
        G = self.k["Getter"]
        return wait(lambda: any(a["node"] == node and a["channel"] == channel for a in G.live.available()), 20)

    def test_1_sensor_channel_paid_by_getter(self):
        O, R, G = (self.k[n] for n in ("Owner", "Relay", "Getter"))
        v = O.live.set_channel({"channel": "battery", "kind": "sensor", "title": "Battery", "who": "anyone", "wage": 100, "on": True})
        self.assertEqual((v["on"], v["rate"], v["who"]), (True, 100, "anyone"))
        self.assertTrue(self._seen(O.signing_key.id, "battery"), "the channel shows in the network with its price")
        a = next(x for x in G.live.available() if x["channel"] == "battery")
        self.assertEqual((a["owner"], a["rate"], a["kind"]), ("Owner", 100, "sensor"))
        for i in range(3):
            O.live.publish({"channel": "battery", "data": {"level": 80 - i, "charging": False}})
        earned = lambda k, frm: k.receivable.get(frm.signing_key.id, 0) + k.counters.get("earned", 0) * 100   # noqa: E731
        relayed0, owner0 = R.counters["relayed_bytes"], earned(O, R)
        s = G.live.watch({"node": O.signing_key.id, "channel": "battery", "on": True})
        self.assertEqual(s["state"], "waiting")
        self.assertTrue(wait(lambda: G.live.view_sub(G.live.inc[O.signing_key.id + "/battery"])["seq"] >= 3, 30),
                        G.live.view_sub(G.live.inc[O.signing_key.id + "/battery"]))
        v = G.live.view_sub(G.live.inc[O.signing_key.id + "/battery"])
        self.assertEqual([x["data"]["level"] for x in v["samples"]], [80, 79, 78], "every value, in order")
        self.assertEqual(v["last"]["data"]["level"], 78)
        self.assertEqual(v["state"], "live")
        self.assertEqual(v["relays"], 1, "over the relay (no direct link)")
        self.assertGreater(v["cost"], 0, "the getter pays")
        self.assertGreater(v["kbit"], 0, "the line is measured")
        self.assertGreater(R.counters["relayed_bytes"] - relayed0, 0)
        self.assertTrue(wait(lambda: earned(O, R) > owner0, 10), "the owner earned its channel rate")
        # a new value arrives with the next pull
        O.live.publish({"channel": "battery", "data": {"level": 77}})
        self.assertTrue(wait(lambda: G.live.view_sub(G.live.inc[O.signing_key.id + "/battery"])["last"]["data"]["level"] == 77, 10))
        mine = O.live.view_channel(O.live.out["battery"])
        self.assertGreaterEqual(mine["viewers"], 1)
        self.assertGreater(mine["pulls"], 0)
        self.assertGreater(mine["earned"], 0)
        self.assertTrue(mine["demand_kbit"], "the viewer told its line speed")
        G.live.watch({"node": O.signing_key.id, "channel": "battery", "on": False})
        self.assertFalse(G.live.inc[O.signing_key.id + "/battery"]["on"])

    def test_2_free_channel_owner_takes_nothing(self):
        O, R, G = (self.k[n] for n in ("Owner", "Relay", "Getter"))
        O.live.set_channel({"channel": "steps", "who": "anyone", "wage": 0, "on": True})
        self.assertTrue(self._seen(O.signing_key.id, "steps"))
        O.live.publish({"channel": "steps", "data": 1234})
        earned = lambda k, frm: k.receivable.get(frm.signing_key.id, 0) + k.counters.get("earned", 0) * 100   # noqa: E731
        owner0 = earned(O, R)
        G.live.inc[O.signing_key.id + "/steps"] = G.live._sub(O.signing_key.id, "steps")
        G.live.inc[O.signing_key.id + "/steps"]["on"] = True
        v = G.live.pull_once(O.signing_key.id, "steps")
        self.assertEqual(v["last"]["data"], 1234)
        time.sleep(1)
        self.assertEqual(earned(O, R), owner0, "free: the owner takes nothing")
        self.assertGreater(v["cost"], 0, "the relay is still paid")
        G.live.inc[O.signing_key.id + "/steps"]["on"] = False

    def test_3_contacts_only_refuses_strangers(self):
        O, G, X = (self.k[n] for n in ("Owner", "Getter", "Other"))
        v = O.live.set_channel({"channel": "gps", "on": True, "wage": 0})
        self.assertEqual(v["who"], "contacts", "location is for contacts from the factory")
        self.assertTrue(self._seen(O.signing_key.id, "gps"))
        O.live.publish({"channel": "gps", "data": {"lat": 47.37, "lon": 8.54, "acc": 12}})
        X.live.inc[O.signing_key.id + "/gps"] = X.live._sub(O.signing_key.id, "gps")
        X.live.inc[O.signing_key.id + "/gps"]["on"] = True
        vx = X.live.pull_once(O.signing_key.id, "gps")
        self.assertEqual(vx["state"], "refused")
        self.assertIn("only for contacts", vx["note"])
        self.assertIsNone(vx["last"])
        X.live.inc[O.signing_key.id + "/gps"]["on"] = False
        G.live.inc[O.signing_key.id + "/gps"] = G.live._sub(O.signing_key.id, "gps")
        G.live.inc[O.signing_key.id + "/gps"]["on"] = True
        vg = G.live.pull_once(O.signing_key.id, "gps")
        self.assertEqual(vg["state"], "live", vg)
        self.assertEqual(vg["last"]["data"]["lat"], 47.37)
        G.live.inc[O.signing_key.id + "/gps"]["on"] = False

    def test_4_video_frames(self):
        O, G = self.k["Owner"], self.k["Getter"]
        O.live.set_channel({"channel": "camera", "kind": "video", "who": "anyone", "wage": 100, "on": True})
        self.assertTrue(self._seen(O.signing_key.id, "camera"))
        frame = b"\xff\xd8" + os.urandom(30_000) + b"\xff\xd9"
        import base64
        r = O.live.publish({"channel": "camera", "blob": "data:image/jpeg;base64," + base64.b64encode(frame).decode()})
        self.assertEqual(r["seq"], 1)
        G.live.inc[O.signing_key.id + "/camera"] = G.live._sub(O.signing_key.id, "camera")
        G.live.inc[O.signing_key.id + "/camera"]["on"] = True
        G.live.inc[O.signing_key.id + "/camera"]["t_next"] = time.time() + 3600   # only these pulls (the loop would race them)
        v = G.live.pull_once(O.signing_key.id, "camera")
        self.assertEqual(v["state"], "live", v)
        self.assertEqual(v["kind"], "video")
        self.assertEqual(base64.b64decode(v["frame_b64"]), frame, "the newest frame, byte for byte")
        self.assertEqual(v["frame_seq"], 1)
        self.assertGreater(v["bytes"], 30_000)
        self.assertGreater(v["kbit"], 0)
        self.assertIsInstance(v["slow"], bool)
        # nothing new: the pull carries no picture and costs little
        b0 = G.live.inc[O.signing_key.id + "/camera"]["bytes"]
        v2 = G.live.pull_once(O.signing_key.id, "camera")
        self.assertEqual(v2["frame_seq"], 1)
        self.assertLess(G.live.inc[O.signing_key.id + "/camera"]["bytes"] - b0, 4000)
        # a second frame replaces the first
        frame2 = b"\xff\xd8" + os.urandom(10_000) + b"\xff\xd9"
        O.live.publish({"channel": "camera", "blob": base64.b64encode(frame2).decode()})
        v3 = G.live.pull_once(O.signing_key.id, "camera")
        self.assertEqual(base64.b64decode(v3["frame_b64"]), frame2)
        self.assertEqual(v3["frame_seq"], 2)
        G.live.inc[O.signing_key.id + "/camera"]["on"] = False

    def test_5_off_and_limits(self):
        O, G = self.k["Owner"], self.k["Getter"]
        O.live.set_channel({"channel": "battery", "on": False})
        self.assertEqual(O.live.out["battery"]["seq"], O.live.out["battery"]["seq"])
        with self.assertRaises(ValueError):
            O.live.publish({"channel": "battery", "data": 1})
        G.live.inc[O.signing_key.id + "/battery"]["on"] = True
        v = G.live.pull_once(O.signing_key.id, "battery")
        self.assertEqual(v["state"], "refused")
        self.assertIn("off", v["note"])
        G.live.inc[O.signing_key.id + "/battery"]["on"] = False
        with self.assertRaises(ValueError):
            O.live.set_channel({"channel": "Bad Name!", "on": True})
        O.live.set_channel({"channel": "big", "on": True})
        with self.assertRaises(ValueError):
            O.live.publish({"channel": "big", "data": "x" * (livestream.MAX_DATA + 1)})
        self.assertEqual(livestream.clean_wage(999), 500)
        self.assertEqual(livestream.rate_of("abc"), 0)
        # settings survive a restart of the module (live.json)
        again = livestream.LiveStreams(O)
        self.assertIn("camera", again.out)
        self.assertEqual(again.out["camera"]["kind"], "video")


if __name__ == "__main__":
    unittest.main()
