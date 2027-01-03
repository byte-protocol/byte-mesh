"""BYTE Live: every source becomes a named live channel that others fetch and pay for per byte (owner 14.12.2026 18:24).

One building block for everything that produces data over time: the phone's sensors (GPS, battery, motion), the
camera as a video stream, later ESP32 readings, PC information, the screen. The owner names a channel («gps»,
«camera»), switches it on and sets a price; whoever watches it pulls the newest values from the owner's device over
the normal BYTE channel and pays per byte: the relays on the way (1:1 plus their wage, mesh/pricing.py) and the
owner's own rate for the channel (wage in percent of the bytes, 0 = free, 100 = 1:1). Nobody in between keeps a copy,
nobody sends anything unasked: the viewer fetches (docs/LIVE.md).

- Channel: `{name, kind: sensor|video, title, who: anyone|contacts, wage}` per device, address «<device> / name»
  (with a bought name: `hanspeter.byte/gps`). Announced in the signed offer as `live: [{name, kind, title, rate, seq}]`,
  so every device in the topology sees what is live and what it costs before it asks.
- Publish (local only, app interface on 127.0.0.1): `POST /api/live/publish {channel, data, blob?}`: `data` is any
  small JSON (a GPS fix, a battery level), `blob` an optional base64 picture (a JPEG frame). Sensor channels keep the
  last KEEP_SAMPLES values, video channels only the newest frame (a live picture has no past).
- Watch (pull): the viewer's node asks `{kind: "live", channel, since}` over the route the privacy slider chooses
  (mesh/privacy.py, 3 relays by default); the reply carries every sample newer than `since` (head) and the newest
  frame (content). The viewer measures the line on every pull (bytes, duration -> kbit/s, rtt) and reports its kbit
  with the next pull: the owner's app lowers or raises the picture quality for the slowest viewer (`demand_kbit`).
  Too slow for video (Bluetooth, sound) is said plainly (`slow`), never a crash: the pictures just come seldom.
- Stream (1.1.2027, task 2b3b): a video channel keeps the pictures and sound pieces of the last MEDIA_KEEP_S seconds
  (`media`), not only the newest picture. A viewer that says `media: 1` gets every piece newer than `since` in one reply
  (pictures older than LATE_VIDEO_S skipped, newest first within its `budget`), so the frame rate it sees is the rate the
  camera sends, not one picture per round trip. Sound: self-contained pieces of about a second (Opus in WebM from the
  app's WebCodecs encoder or MediaRecorder, `audio` + `dur_ms` + `ago_ms` in publish), kind `video` (picture + sound) or `audio` (sound only). The viewer's app
  plays both with a short buffer (`/api/live/media`). A viewer without `media` (up to 0.192) gets the newest picture only.
- Who: `anyone` (public, like a hosted site) or `contacts` (only confirmed contacts, proven by the request signature of
  the onion like a file grant). Location and camera are «contacts» from the factory, the app says so when switching on.
- Money: the owner earns its rate x bytes for every delivered reply (like a hosted site), each relay 1:1 plus wage; the
  viewer pays all of it with every pull (node.request books payable/receivable, invoices follow as for everything else).
"""
import base64
import collections
import json
import os
import re
import threading
import time

from . import names, pricing, units

KINDS = ("live",)                  # onion request kinds served here
CHANNEL = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
CHANNEL_KINDS = ("sensor", "video", "audio")
MEDIA_KINDS = ("video", "audio")   # channels with a media ring (pictures and/or sound pieces)
WHO = ("anyone", "contacts")
KEEP_SAMPLES = 300                 # sensor values kept per channel (a viewer that pulls every second misses nothing)
MAX_DATA = 4096                    # one JSON sample (bytes, canonical)
MAX_BLOB = 512 * 1024              # one frame (JPEG) from the app to its own node
PULL_SAMPLES = 60                  # samples per pull at most
PULL_REPLY = MAX_BLOB + 64 * 1024  # largest reply a viewer allows per pull (one frame + samples)
SLOW_KBIT = 40                     # below this the line is too slow for pictures: the app says so
LOOP_S = 0.1
SENSOR_PULL_S = 1.0                # a sensor channel is pulled once a second
VIDEO_GAP_S = 0.05                 # a video channel is pulled again right after the last reply
IDLE_S = 20                        # viewers not heard of for this long no longer count
DEMAND_S = 15                      # the kbit hints of the viewers from the last seconds decide the picture quality
MAX_AUDIO = 96 * 1024             # one sound piece (about a second of Opus: 3-8 kB)
MEDIA_KEEP_S = 4.0                 # pictures and sound pieces of the last seconds stay for the viewers' next pull
MEDIA_KEEP_BYTES = 4 * 1024 * 1024
LATE_VIDEO_S = 1.5                 # a picture older than this is not sent any more: a viewer behind gets the newest ones
LATE_AUDIO_S = 3.0                 # sound pieces older than this neither (the player's buffer is shorter)
MEDIA_BUDGET = 1024 * 1024         # media bytes per channel and reply when the viewer names no budget
VIEW_MEDIA = 400                   # pieces a viewer's node keeps for its app (/api/live/media)
MIMES = ("image/jpeg", "image/webp", "image/png", "audio/webm", "audio/ogg", "audio/mp4", "audio/mpeg", "audio/wav")
PRIVATE_DEFAULT = ("gps", "location", "camera", "video", "screen", "sound", "microphone")   # «contacts» from the factory
WAGE_DEFAULT = 100                 # a new channel asks 1:1 like a relay; the owner sets 0 = free in the app
INVOICE_S = 5                      # the owner invoices a viewer at most every INVOICE_S seconds ...


@units.on_change
def _rescale():
    """INVOICE_MIN follows the unit of the network (units.apply, task 44bc)."""
    global INVOICE_MIN
    INVOICE_MIN = 2000 * units.UNITS_PER_BYTE   # ... or as soon as 2000 BYTE are open (a receipt costs a TPM signature: 1-3 s, measured 14.12.)



_LOCK = threading.RLock()


def clean_wage(v) -> int:
    """Percent of the bytes the owner asks (0 free, 100 = 1:1, up to pricing.MAX_MARKUP + 100 like the relay wage)."""
    try:
        return max(0, min(500, int(round(float(v)))))
    except (TypeError, ValueError):
        return 0


def rate_of(wage) -> int:
    """Hundredths of a BYTE per byte = the wage in percent (pricing.py: 100 = 1:1)."""
    return clean_wage(wage)


def _b64(v, what, limit, too_big, mime=None, default=""):
    """A base64 piece from the app (a canvas or MediaRecorder data URL is fine) -> (bytes, mime) or (None, None)."""
    if not v:
        return None, None
    s = str(v)
    if s.startswith("data:"):
        head, _, s = s.partition(",")
        mime = mime or head[5:].split(";")[0]
    try:
        b = base64.b64decode(s, validate=False)
    except ValueError as e:
        raise ValueError(f"{what} is not base64") from e
    if len(b) > limit:
        raise ValueError(too_big % (limit // 1024))
    mime = str(mime or default).split(";")[0].strip().lower()
    return b, (mime if mime in MIMES else default)


class LiveStreams:
    """Lives in a mesh node: own channels (published here, fetched by others) and watched channels (fetched from others)."""

    def __init__(self, node):
        self.node = node
        self.path = os.path.join(node.data_dir, "live.json")
        self.out = {}        # name -> channel (settings + the newest values)
        self.inc = {}        # "<node id>/<channel>" -> subscription
        self.running = False
        self.busy = set()
        self._inv = {}       # link id -> time of the last invoice for live pulls
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            for c in d.get("out", []):
                self.out[c["name"]] = self._channel(c)
            for s in d.get("in", []):
                k = s["node"] + "/" + s["channel"]
                self.inc[k] = dict(self._sub(s["node"], s["channel"]), on=bool(s.get("on")), cost=s.get("cost", 0),
                                   bytes=s.get("bytes", 0), title=s.get("title", ""), kind=s.get("kind", "sensor"))
        except (OSError, ValueError, KeyError, TypeError):
            pass

    # ---- channels of this device -------------------------------------------------------------------------------
    def _channel(self, c):
        name = str(c.get("name", ""))
        return {"name": name, "kind": c["kind"] if c.get("kind") in CHANNEL_KINDS else "sensor",
                "title": str(c.get("title") or name)[:40],
                "who": c["who"] if c.get("who") in WHO else ("contacts" if name in PRIVATE_DEFAULT else "anyone"),
                "wage": clean_wage(c.get("wage", WAGE_DEFAULT)), "on": bool(c.get("on")), "since": c.get("since") or 0,
                "seq": 0, "samples": collections.deque(maxlen=KEEP_SAMPLES), "frame": None, "frame_seq": 0,
                "frame_t": 0, "bytes_in": 0, "bytes_served": 0, "pulls": 0, "earned": 0,
                "viewers": {}, "demand": collections.deque(maxlen=200), "media": collections.deque(), "media_bytes": 0,
                "audio_in": 0}

    def save(self):
        with _LOCK:
            d = {"out": [{k: c[k] for k in ("name", "kind", "title", "who", "wage", "on", "since")} for c in self.out.values()],
                 "in": [{k: s[k] for k in ("node", "channel", "on", "cost", "bytes", "title", "kind")} for s in self.inc.values()]}
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, self.path)

    def set_channel(self, d):
        """The app: `{channel, on?, kind?, title?, who?, wage?}`; switching on announces the channel to the network."""
        name = str(d.get("channel") or d.get("name") or "").strip().lower()
        if not CHANNEL.fullmatch(name):
            raise ValueError("Channel name: letters, digits, - or _ (up to 32)")
        with _LOCK:
            c = self.out.get(name) or self._channel({"name": name, "kind": d.get("kind")})
            if "kind" in d and d["kind"] in CHANNEL_KINDS:
                c["kind"] = d["kind"]
            if "title" in d:
                c["title"] = str(d["title"] or name)[:40]
            if "who" in d and d["who"] in WHO:
                c["who"] = d["who"]
            if "wage" in d:
                c["wage"] = clean_wage(d["wage"])
            if "on" in d:
                on = bool(d["on"])
                if on and not c["on"]:
                    c["since"] = int(time.time())
                if not on:   # off: nothing of the past stays here either
                    c["samples"].clear()
                    c["frame"], c["frame_seq"], c["viewers"] = None, 0, {}
                    c["media"].clear()
                    c["media_bytes"] = 0
                c["on"] = on
            self.out[name] = c
        self.save()
        try:
            self.node._send_offer()   # the offer carries the list of live channels
        except Exception:   # noqa: BLE001 - not yet started (tests)
            pass
        return self.view_channel(c)

    def remove_channel(self, name):
        with _LOCK:
            self.out.pop(str(name), None)
        self.save()
        try:
            self.node._send_offer()
        except Exception:   # noqa: BLE001
            pass
        return {"removed": name}

    def publish(self, d):
        """The source (app, sensor script, ESP32 bridge): `{channel, data?, blob?}`. Returns the new sequence number."""
        name = str(d.get("channel") or "").strip().lower()
        c = self.out.get(name)
        if c is None or not c["on"]:
            raise ValueError("Channel is off: switch it on first")
        data = d.get("data")
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")) if data is not None else ""
        if len(raw.encode()) > MAX_DATA:
            raise ValueError(f"One value may have at most {MAX_DATA} bytes")
        blob, mime = _b64(d.get("blob"), "blob", MAX_BLOB, "One frame may have at most %d kB", d.get("mime"), "image/jpeg")
        sound, smime = _b64(d.get("audio"), "audio", MAX_AUDIO, "One sound piece may have at most %d kB", d.get("audio_mime"), "audio/webm")
        if sound is not None and c["kind"] not in MEDIA_KINDS:
            raise ValueError("Sound goes into a video or sound channel")
        try:
            dur = max(0, min(10000, int(d.get("dur_ms") or 0)))
            # when the piece began, told by the source's own sound clock (a stalled page posts late, the piece is not late)
            ago = max(0, min(10000, int(d["ago_ms"]))) if d.get("ago_ms") is not None else dur
        except (TypeError, ValueError):
            dur = ago = 0
        with _LOCK:
            t = time.time()
            if sound is None or data is not None or blob is not None:
                c["seq"] += 1
            if data is not None:
                c["samples"].append({"seq": c["seq"], "t": round(t, 3), "data": data})
            if blob is not None:
                c["frame"], c["frame_seq"], c["frame_t"] = blob, c["seq"], t
                if c["kind"] in MEDIA_KINDS:
                    self._keep(c, {"seq": c["seq"], "t": round(t, 3), "tr": "v", "mime": mime, "dur": 0, "blob": blob})
            if sound is not None:
                c["seq"] += 1
                # the piece was recorded in the last dur ms: its start is what the player lines up with the pictures
                self._keep(c, {"seq": c["seq"], "t": round(t - ago / 1000.0, 3), "tr": "a", "mime": smime, "dur": dur, "blob": sound})
                c["audio_in"] += 1
            c["bytes_in"] += len(raw) + (len(blob) if blob else 0) + (len(sound) if sound else 0)
            return {"ok": True, "seq": c["seq"], "viewers": self._viewers(c), "demand_kbit": self._demand(c)}

    def _keep(self, c, e):
        """The media ring of a channel: the last MEDIA_KEEP_S seconds, at most MEDIA_KEEP_BYTES (under _LOCK)."""
        c["media"].append(e)
        c["media_bytes"] += len(e["blob"])
        t = time.time()
        while len(c["media"]) > 1 and (t - c["media"][0]["t"] > MEDIA_KEEP_S or c["media_bytes"] > MEDIA_KEEP_BYTES):
            c["media_bytes"] -= len(c["media"].popleft()["blob"])

    def _viewers(self, c):
        t = time.time()
        for k in [k for k, v in c["viewers"].items() if t - v > IDLE_S]:
            del c["viewers"][k]
        return len(c["viewers"])

    def _demand(self, c):
        """The slowest line among the viewers of the last seconds (kbit/s), None without viewers."""
        t = time.time()
        xs = [k for tt, k in c["demand"] if t - tt < DEMAND_S and k]
        return min(xs) if xs else None

    def invoice_due(self, link_id, receivable):
        """Live pulls come many times a second: invoice the neighbour every INVOICE_S or from INVOICE_MIN open, not per pull."""
        t = time.time()
        if receivable >= INVOICE_MIN or t - self._inv.get(link_id, 0) >= INVOICE_S:
            self._inv[link_id] = t
            return True
        return False

    def offer(self):
        """Signed part of the node's offer: what is live here and what it costs."""
        with _LOCK:
            return [{"name": c["name"], "kind": c["kind"], "title": c["title"], "rate": rate_of(c["wage"]),
                     "who": c["who"], "seq": c["seq"]} for c in self.out.values() if c["on"]]

    def serve(self, a, sender, proven):
        """The onion request of a viewer: `{kind: "live", channel, since, kbit?}` for one channel, or
        `{kind: "live", channels: {name: since, ...}, kbit?}` for every channel of this device it watches (one request,
        one invoice, one round trip instead of one per channel). Head: samples newer than `since`, content: the newest
        frame(s) (video), several frames one after the other with `frame_len` per channel. Returns (head, content)."""
        if isinstance(a.get("channels"), dict):
            heads, blobs = [], []
            for name, since in list(a["channels"].items())[:16]:
                try:
                    h, raw = self._serve_one(str(name), since, sender, proven, a)
                    h["frame_len"] = len(raw)
                    blobs.append(raw)
                except ValueError as e:
                    h = {"channel": str(name)[:32], "error": str(e)[:120]}
                heads.append(h)
            return {"channels": heads}, b"".join(blobs)
        return self._serve_one(str(a.get("channel") or ""), a.get("since", 0), sender, proven, a)

    def _serve_one(self, name, since, sender, proven, a):
        c = self.out.get(name)
        if c is None or not c["on"]:
            raise ValueError("not live: this channel is off")
        if c["who"] == "contacts":
            if not (proven and sender and self.node.may_talk(sender)):
                raise ValueError("only for contacts of the owner")
        try:
            since = max(0, int(since))
        except (TypeError, ValueError):
            since = 0
        with _LOCK:
            key = sender if (proven and sender) else "anon-%s" % str(a.get("vid") or "")[:16]
            c["viewers"][key] = time.time()
            try:
                kb = float(a.get("kbit") or 0)
            except (TypeError, ValueError):
                kb = 0
            if kb:
                c["demand"].append((time.time(), kb))
            samples = [s for s in c["samples"] if s["seq"] > since][-PULL_SAMPLES:]
            if a.get("media") and c["kind"] in MEDIA_KINDS:
                items, content = self._media_since(c, since, a.get("budget"))
                head = {"channel": name, "kind": c["kind"], "seq": c["seq"], "samples": samples, "media": items,
                        "viewers": self._viewers(c), "rate": rate_of(c["wage"]), "t": round(time.time(), 3)}
                vs = [m for m in items if m["tr"] == "v"]
                head["frame_seq"], head["frame_t"] = (vs[-1]["seq"], vs[-1]["t"]) if vs else (None, None)
            else:   # a viewer up to 0.192: the newest picture only
                content = c["frame"] if (c["kind"] == "video" and c["frame"] and c["frame_seq"] > since) else b""
                head = {"channel": name, "kind": c["kind"], "seq": c["seq"], "samples": samples,
                        "frame_seq": c["frame_seq"] if content else None, "frame_t": round(c["frame_t"], 3) if content else None,
                        "viewers": self._viewers(c), "rate": rate_of(c["wage"])}
            n = len(json.dumps(head, separators=(",", ":"))) + len(content)
            c["pulls"] += 1
            c["bytes_served"] += n
            c["earned"] += rate_of(c["wage"]) * n   # hundredths of a BYTE, what the viewer promised for these bytes
        return head, content

    def _media_since(self, c, since, budget):
        """The pieces newer than `since` for one reply (under _LOCK): every sound piece not older than LATE_AUDIO_S, then
        the pictures not older than LATE_VIDEO_S newest first while they fit `budget` (the newest always). In seq order."""
        try:
            budget = max(16 * 1024, min(PULL_REPLY * 4, int(budget or MEDIA_BUDGET)))
        except (TypeError, ValueError):
            budget = MEDIA_BUDGET
        t = time.time()
        new = [m for m in c["media"] if m["seq"] > since]
        pick = [m for m in new if m["tr"] == "a" and t - m["t"] - m["dur"] / 1000.0 <= LATE_AUDIO_S]
        used = sum(len(m["blob"]) for m in pick)
        pics = [m for m in new if m["tr"] == "v"]
        for i, m in enumerate(reversed(pics)):
            if i and (t - m["t"] > LATE_VIDEO_S or used + len(m["blob"]) > budget):
                break
            pick.append(m)
            used += len(m["blob"])
        pick.sort(key=lambda m: m["seq"])
        return ([{"seq": m["seq"], "t": m["t"], "tr": m["tr"], "mime": m["mime"], "dur": m["dur"], "len": len(m["blob"])}
                 for m in pick], b"".join(m["blob"] for m in pick))

    def view_channel(self, c):
        with _LOCK:
            last = c["samples"][-1] if c["samples"] else None
            return {"name": c["name"], "kind": c["kind"], "title": c["title"], "who": c["who"], "wage": c["wage"],
                    "rate": rate_of(c["wage"]), "on": c["on"], "since": c["since"], "seq": c["seq"],
                    "last": last, "frame_seq": c["frame_seq"], "frame_age_s": round(time.time() - c["frame_t"], 1) if c["frame_t"] else None,
                    "viewers": self._viewers(c), "demand_kbit": self._demand(c), "pulls": c["pulls"],
                    "bytes_served": c["bytes_served"], "earned": pricing.to_byte(c["earned"]),
                    "media_s": round(c["media"][-1]["t"] - c["media"][0]["t"], 1) if len(c["media"]) > 1 else 0,
                    "sound_pieces": c["audio_in"],
                    "address": self._address(c["name"])}

    def _address(self, name):
        """Where a channel of mine can be opened by name: `word.byte/live/<channel>` once the owner mounted it under a
        name (names_mount) or under the short address (identity_mount, `three-words.id.byte/live/<channel>`); before that
        only the device + channel (the Live page lists it anyway)."""
        n = getattr(self.node, "names", None)
        me = self.node.signing_key.id
        val = me + "/" + name
        try:
            for st in n.owned_by(self.node.account.id, nick=True) + n.owned_by(self.node.account.id):
                for k, tg in (st.get("entries") or {}).items():
                    if k.startswith(names.LIVE_DIR + "/") and tg and tg[0].get("kind") == "stream" and tg[0].get("value") == val:
                        return f"{names.label(st['name'])}.{names.TLD}/{k}"
            card = self.node._my_card() if hasattr(self.node, "_my_card") else None
            for k, tg in ((card or {}).get("entries") or {}).items():
                if k.startswith(names.LIVE_DIR + "/") and tg and tg[0].get("value") == val:
                    return f"{self.node.identity_status()['address']}/{k}"
        except Exception:   # noqa: BLE001
            pass
        return f"{self.node.name}/{name}"

    def mount(self, name, channel, target=None):
        """`{name, channel}`: show the channel at name.byte/live/<channel> (name "" or None = the short address); `remove`
        takes it off. Returns the address."""
        ch = str(channel or "").strip().lower()
        if not CHANNEL.fullmatch(ch):
            raise ValueError("Channel name: letters, digits, - or _ (up to 32)")
        val = None if target == "remove" else self.node.signing_key.id + "/" + ch
        if name:
            self.node.names_mount(name, names.LIVE_DIR + "/" + ch, "stream", val)
        else:
            self.node.identity_mount(names.LIVE_DIR + "/" + ch, "stream", val)
        return {"channel": ch, "address": self._address(ch)}

    # ---- channels of other devices this node watches -----------------------------------------------------------
    def _sub(self, node, channel):
        return {"node": node, "channel": channel, "on": False, "seq": 0, "samples": collections.deque(maxlen=KEEP_SAMPLES),
                "frame": None, "frame_seq": 0, "frame_t": 0, "state": "off", "note": "", "cost": 0, "bytes": 0,
                "kbit": 0, "rtt_ms": 0, "route": [], "relays": None, "pulls": 0, "t_last": 0, "t_next": 0,
                "frames": collections.deque(maxlen=20), "title": "", "kind": "sensor", "rate": None, "slow": False,
                "media": collections.deque(maxlen=VIEW_MEDIA), "mseq": 0, "vt": collections.deque(maxlen=120),
                "audio_bytes": 0, "audio_s": 0.0, "video_bytes": 0, "lag_ms": 0}

    def available(self):
        """Every live channel the topology knows (signed offers), with the owner's name and price."""
        out = []
        topo = dict(getattr(self.node, "topo", {}))
        me = self.node.signing_key.id
        for nid, a in topo.items():
            if nid == me:
                continue
            for c in a.get("live") or []:
                if not isinstance(c, dict) or not CHANNEL.fullmatch(str(c.get("name", ""))):
                    continue
                k = nid + "/" + c["name"]
                s = self.inc.get(k)
                out.append({"node": nid, "owner": a.get("name", nid[:8]), "channel": c["name"], "kind": c.get("kind", "sensor"),
                            "title": c.get("title") or c["name"], "rate": int(c.get("rate", 0)), "who": c.get("who", "anyone"),
                            "watching": bool(s and s["on"]), "key": k})
        return sorted(out, key=lambda x: (x["owner"], x["channel"]))

    def watch(self, d):
        """`{node, channel, on}`: start or stop fetching a channel of another device. `{address: "word.byte/live/gps"}` (or
        a short address) instead of node + channel: the name says which device publishes the channel."""
        node, ch = str(d.get("node") or ""), str(d.get("channel") or "")
        if d.get("address") and not (node and ch):
            r = self.node.names_resolve(str(d["address"]))
            tg = next((t for t in (r.get("targets") or []) if isinstance(t, dict) and t.get("kind") == "stream"), None)
            if not tg:
                raise ValueError(f"{d['address']} does not point to a live channel" + (f": {r['status']}" if r.get("status") else ""))
            node, _, ch = str(tg["value"]).partition("/")
        if not re.fullmatch(r"[0-9a-f]{64}", node) or not CHANNEL.fullmatch(ch):
            raise ValueError("node id and channel name needed")
        k = node + "/" + ch
        with _LOCK:
            s = self.inc.get(k) or self._sub(node, ch)
            on = bool(d.get("on", True))
            if on and not s["on"]:
                s.update(state="waiting", note="", seq=0, t_next=0, slow=False)
                s["samples"].clear()
                s["frame"], s["frame_seq"] = None, 0
                s["media"].clear()
                s["vt"].clear()
                a = next((x for x in self.available() if x["key"] == k), None)
                if a:
                    s["title"], s["kind"], s["rate"] = a["title"], a["kind"], a["rate"]
            if not on:
                s.update(state="off", note="")
            s["on"] = on
            self.inc[k] = s
        self.save()
        self.start()
        return self.view_sub(s)

    def forget(self, d):
        k = str(d.get("node") or "") + "/" + str(d.get("channel") or "")
        with _LOCK:
            self.inc.pop(k, None)
        self.save()
        return {"removed": k}

    def view_sub(self, s):
        with _LOCK:
            fr = s["frame"]
            fps = 0
            t = time.time()
            vt = [x for x in s["vt"] if t - x[0] < 5]   # pictures that arrived in the last 5 s, by the owner's clock
            if len(vt) >= 2:
                span = vt[-1][1] - vt[0][1]
                fps = round((len(vt) - 1) / span, 1) if span > 0 else 0
            return {"key": s["node"] + "/" + s["channel"], "node": s["node"], "owner": self.node.name_of(s["node"]),
                    "channel": s["channel"], "title": s["title"], "kind": s["kind"], "rate": s["rate"], "on": s["on"],
                    "state": s["state"], "note": s["note"], "seq": s["seq"],
                    "last": s["samples"][-1] if s["samples"] else None, "samples": list(s["samples"])[-30:],
                    "frame_b64": base64.b64encode(fr).decode() if fr else None, "frame_seq": s["frame_seq"],
                    "frame_age_s": round(time.time() - s["frame_t"], 1) if s["frame_t"] else None, "fps": fps,
                    "cost": s["cost"], "bytes": s["bytes"], "kbit": round(s["kbit"]), "rtt_ms": round(s["rtt_ms"]),
                    "route": s["route"], "relays": s["relays"], "pulls": s["pulls"], "slow": s["slow"],
                    "age_s": round(time.time() - s["t_last"], 1) if s["t_last"] else None,
                    "sound": bool(s["audio_bytes"]), "sound_s": round(s["audio_s"], 1), "audio_bytes": s["audio_bytes"],
                    "video_bytes": s["video_bytes"], "lag_ms": round(s["lag_ms"]), "mseq": s["mseq"]}

    def view(self):
        with _LOCK:
            return {"mine": [self.view_channel(c) for c in self.out.values()],
                    "watching": [self.view_sub(s) for s in self.inc.values()],
                    "available": self.available(), "slow_kbit": SLOW_KBIT,
                    "node": self.node.signing_key.id}   # a channel of mine at a name: «<node>/<channel>» (names_mount)

    def pull_once(self, node, channel):
        """One pull, for tests and for the local poll of a device: returns the subscription view."""
        k = node + "/" + channel
        s = self.inc.get(k)
        if s is None:
            raise ValueError("not watching this channel")
        self._pull(s)
        return self.view_sub(s)

    def _route(self, node, channel, est):
        r = self.node.routes_for("send", {"type": "live", "node": node, "channel": channel}, est)
        return r.get("chosen"), r

    def _group(self, node):
        return [x for x in self.inc.values() if x["node"] == node and x["on"]]

    def _pull(self, s):
        """One round trip for every watched channel of this owner (s and its siblings): one request, one invoice."""
        return self._pull_group(s["node"], self._group(s["node"]) or [s])

    def _pull_group(self, node, subs):
        video = any(x["kind"] in MEDIA_KINDS for x in subs)
        est = (MAX_BLOB // 4 if video else 2048) * max(1, len(subs))
        w, r = self._route(node, subs[0]["channel"], est)
        if not w:
            for x in subs:
                x["state"], x["note"] = "waiting", (r.get("note") or "No route to this device yet")
            return False
        dest_price = w["rate"] - sum(int(self.node.topo.get(h, {}).get("price", 0)) for h in w["hops"][:-1])
        kbit = max((x["kbit"] for x in subs), default=0)
        req = {"kind": "live", "channels": {x["channel"]: x["seq"] for x in subs}, "kbit": round(kbit) if kbit else 0}
        # the reply limit is what the viewer promises to pay for: a few times the last reply, not the theoretical largest
        # frame (measured 14.12.: 3 x 576 kB x 2 BYTE/byte = 3.5 M BYTE promised per pull, the Laptop could not pull)
        last = max((x.get("last_reply", 0) for x in subs), default=0)
        max_reply = min(PULL_REPLY * max(1, min(len(subs), 4)), max(64 * 1024, last * 4))
        if video:   # every picture and sound piece since the last pull, as much as the reply may carry (the owner trims)
            req["media"] = 1
            req["budget"] = max(16 * 1024, (max_reply - 16 * 1024) // max(1, len(subs)))
        t0 = time.time()
        try:
            head, raw, stat = self.node.request(w["hops"], max(0, dest_price), req, max_reply, time_limit=20)
        except Exception as ex:   # noqa: BLE001 - link gone, timeout, balance
            for x in subs:
                x["state"], x["note"] = "waiting", str(ex)[:200]
            return False
        dt = max(0.001, time.time() - t0)
        if not head.get("ok"):
            txt = str(head.get("text", ""))[:200]
            if txt.startswith("Reply of"):   # larger than the limit: the next pull allows more
                for x in subs:
                    x["last_reply"] = max_reply
                    x["state"], x["note"] = "waiting", txt
                return False
            for x in subs:
                x["state"], x["note"] = "refused", txt
            return False
        # what this pull moved and cost: the request's statistics already hold request + reply and every share on the way,
        # the owner's rate included (node.request: cost = rate of the whole route x charged bytes). Up to 1.1.2027 the reply
        # and the owner's share were added a second time here: the viewer saw about twice the bytes and the price it paid.
        n = int(stat.get("bytes") or (len(raw) + 256))
        cost = float(stat["cost"]) if "cost" in stat else pricing.to_byte(max(0, dest_price) * (len(raw) + 256))
        for x in subs:
            x["last_reply"] = len(raw) + 2048
        by = {h.get("channel"): h for h in (head.get("channels") or []) if isinstance(h, dict)}
        pos, ok_any = 0, False
        with _LOCK:
            for x in subs:
                h = by.get(x["channel"])
                if h is None:
                    continue
                frame = b""
                if h.get("frame_len"):
                    frame, pos = raw[pos:pos + int(h["frame_len"])], pos + int(h["frame_len"])
                share = (len(frame) + 300) / max(1, len(raw) + 300 * len(subs))
                x["cost"] += cost * share
                x["bytes"] += int(n * share)
                x["route"], x["relays"] = stat.get("route", []), max(0, len(w["hops"]) - 1)
                x["rtt_ms"] = 0.7 * x["rtt_ms"] + 0.3 * dt * 1000 if x["rtt_ms"] else dt * 1000
                kb = n * 8 / dt / 1000
                x["kbit"] = 0.6 * x["kbit"] + 0.4 * kb if x["kbit"] else kb
                x["pulls"] += 1
                if h.get("error"):
                    x["state"], x["note"] = "refused", str(h["error"])[:200]
                    continue
                ok_any = True
                x["kind"] = h.get("kind", x["kind"])
                x["rate"] = h.get("rate", x["rate"])
                if int(h.get("seq", 0)) < x["seq"]:   # the owner started again (its counter is new): take everything
                    x["seq"] = 0
                for y in h.get("samples") or []:
                    if isinstance(y, dict) and int(y.get("seq", 0)) > x["seq"]:
                        x["samples"].append(y)
                if isinstance(h.get("media"), list):
                    self._take_media(x, h, frame)
                elif frame and h.get("frame_seq"):
                    x["frame"], x["frame_seq"], x["frame_t"] = frame, int(h["frame_seq"]), time.time()
                    x["frames"].append(time.time())
                    x["vt"].append((time.time(), time.time()))
                    x["video_bytes"] += len(frame)
                x["seq"] = max(x["seq"], int(h.get("seq", 0)))
                x["t_last"] = time.time()
                x["slow"] = bool(x["kind"] in MEDIA_KINDS and x["kbit"] and x["kbit"] < SLOW_KBIT)
                x["state"], x["note"] = "live", ("Line too slow for pictures (%d kbit/s): they come seldom" % x["kbit"]) if x["slow"] else ""
        return ok_any

    def _take_media(self, x, h, raw):
        """The pieces of one reply into the subscription (under _LOCK): each gets a local number for the app's player."""
        pos, now = 0, time.time()
        try:
            skew = now - float(h.get("t") or now)   # the owner's clock against mine (plus the time the reply travelled)
        except (TypeError, ValueError):
            skew = 0.0
        for m in h["media"]:
            if not isinstance(m, dict):
                continue
            n = max(0, int(m.get("len", 0)))
            b, pos = raw[pos:pos + n], pos + n
            if len(b) != n or int(m.get("seq", 0)) <= x["seq"]:
                continue
            x["mseq"] += 1
            tr = "a" if m.get("tr") == "a" else "v"
            e = {"n": x["mseq"], "seq": int(m["seq"]), "t": float(m.get("t") or 0), "tr": tr,
                 "mime": str(m.get("mime") or ("audio/webm" if tr == "a" else "image/jpeg"))[:24],
                 "dur": max(0, int(m.get("dur") or 0)), "blob": b, "rx": now}
            x["media"].append(e)
            if tr == "v":
                x["frame"], x["frame_seq"], x["frame_t"] = b, e["seq"], now
                x["frames"].append(now)
                x["vt"].append((now, e["t"]))
                x["video_bytes"] += n
                lag = max(0.0, (now - skew - e["t"]) * 1000)   # how old the picture is when it arrives (owner's clock)
                x["lag_ms"] = 0.8 * x["lag_ms"] + 0.2 * lag if x["lag_ms"] else lag
            else:
                x["audio_bytes"] += n
                x["audio_s"] += e["dur"] / 1000.0

    def media(self, d):
        """The app's player: `{node, channel, since}` -> the pieces that came after its number `since` (base64), with the
        owner's time `t` of each, so pictures and sound play in step with a short buffer. A new player (since 0) starts
        with the last second."""
        k = str(d.get("node") or "") + "/" + str(d.get("channel") or "")
        s = self.inc.get(k)
        if s is None:
            raise ValueError("not watching this channel")
        try:
            since = int(d.get("since", 0))
        except (TypeError, ValueError):
            since = 0
        with _LOCK:
            items = [m for m in s["media"] if m["n"] > since]
            if since <= 0 and s["media"]:
                last = s["media"][-1]["t"]
                items = [m for m in items if last - m["t"] <= (2.0 if m["tr"] == "a" else 1.0)]
            return {"key": k, "n": s["mseq"], "state": s["state"], "note": s["note"], "kind": s["kind"],
                    "items": [{"n": m["n"], "t": m["t"], "tr": m["tr"], "mime": m["mime"], "dur": m["dur"], "rx": round(m["rx"], 3),
                               "b64": base64.b64encode(m["blob"]).decode()} for m in items]}

    def start(self):
        if self.running:
            return
        self.running = True
        threading.Thread(target=self._loop, daemon=True, name="live-pull").start()

    def _loop(self):
        while self.running and getattr(self.node, "running", True):
            t = time.time()
            due = [s for s in list(self.inc.values()) if s["on"] and t >= s["t_next"]]
            nodes = []
            for s in due:
                if s["node"] not in nodes and s["node"] not in self.busy:
                    nodes.append(s["node"])
            for node in nodes:
                self.busy.add(node)
                threading.Thread(target=self._pull_then_schedule, args=(node,), daemon=True).start()
            time.sleep(LOOP_S)

    def _pull_then_schedule(self, node):
        subs = self._group(node)
        ok = False
        try:
            ok = bool(subs) and self._pull_group(node, subs)
        finally:
            for s in subs:
                gap = (VIDEO_GAP_S if s["kind"] in MEDIA_KINDS else SENSOR_PULL_S) if ok else 2.0
                if s["state"] == "refused":
                    gap = 5.0
                s["t_next"] = time.time() + gap
            self.busy.discard(node)

    # ---- app interface -----------------------------------------------------------------------------------------
    def api(self, method, path, d):
        if path == "/api/live" and method == "GET":
            return self.view()
        if path == "/api/live/publish":
            return self.publish(d)
        if path == "/api/live/channel":
            if d.get("remove"):
                return self.remove_channel(d.get("channel"))
            return self.set_channel(d)
        if path == "/api/live/mount":   # {"channel", "name": "@word" | "word" | "" (short address), "remove"?}
            return self.mount(d.get("name"), d.get("channel"), "remove" if d.get("remove") else None)
        if path == "/api/live/watch":
            if d.get("forget"):
                return self.forget(d)
            return self.watch(d)
        if path == "/api/live/media":   # the app's player: pictures and sound pieces after its number `since`
            return self.media(d)
        if path == "/api/live/pull":   # a device polls what came in (its own subscription), without the app
            k = str(d.get("node") or "") + "/" + str(d.get("channel") or "")
            s = self.inc.get(k)
            if s is None:
                raise ValueError("not watching this channel")
            v = self.view_sub(s)
            try:
                since = int(d.get("since", 0))
            except (TypeError, ValueError):
                since = 0
            v["samples"] = [x for x in list(s["samples"]) if x["seq"] > since]
            return v
        raise ValueError("unknown live call")
