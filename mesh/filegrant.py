"""BYTE file sharing to a contact: nobody sends a file, the contact gets it (owner 12.12.2026 08:36).

«You cannot send files, you can only fetch files.» The owner shares a file with ONE contact; the contact gets a
small card in the chat (name, size, kind) and downloads the file itself from the owner's device (pull). docs/FILES.md.

- Grant: signed by the owner over {gid, owner, to, name, size, mime, sha256, chunk, exp, t} ("BYTE-grant|" + canonical).
  Bound to one contact: the owner serves a piece only to the device id in `to`, proven by the request signature of the
  onion (the "BYTE-direct" proof over the reply key, mesh/node.py `request`), and only while it is still a contact.
  Not transferable: somebody else holding the card gets nothing. Revocable: the owner stops sharing (the copy is deleted,
  every later request is refused, the contact's card turns «no longer shared»). Optional expiry (`exp`, Unix time).
- Download: piece by piece (CHUNK) over the normal BYTE channel: route and privacy slider as for every delivery
  (`routes_for`, mesh/privacy.py), onion request, reply encrypted end to end with the one-time reply key (relays see
  ciphertext only). The owner takes nothing (direct = free); the downloader pays the relays on the way 1:1 plus their
  markup in BYTE (mesh/pricing.py), like every request.
- Resume (common transfer layer mesh/transfer.py, docs/TRANSFER.md): pieces land in a .part file, the list of pieces is kept on disk; an interrupted download (link gone, app
  closed) continues with the missing pieces. At the end the whole file is checked against `sha256`.
- Owner offline: the card says «Waiting until X is online» and the download starts by itself once X is reachable.
  The owner has to be online while the file is fetched; nobody keeps a copy in between (owner 08:37; a provider that
  keeps it ready, Republish/Hosting, is a later step).
- The card itself is a small signed message to the contact (kind "file_card"); if the contact is out of reach it waits
  here and goes out once a route exists. Cards and revocations go only to contacts (`may_talk`).
"""
import base64
import hashlib
import json
import os
import re
import threading
import time

from . import transfer
from .crypto import canonical, random_bytes, verify

CHUNK = 64 * 1024                 # one piece per request (fits a reply over Bluetooth well within the time limit)
PUT_MAX = 4 * 1024 * 1024         # one upload piece from the app to its own node (base64 in JSON)
MAX_FILE = 4 * 1024 ** 3
EXPIRY = {"never": 0, "hour": 3600, "day": 86400, "week": 7 * 86400}   # the app offers these, nobody types a date
KINDS = ("file", "file_card", "file_revoke")
LOOP_S = 3
GRANT_PURPOSE = b"BYTE-grant|"
REVOKE_PURPOSE = b"BYTE-grant-revoke|"


def _safe_name(name):
    n = re.sub(r"[\\/:*?\"<>|\x00-\x1f]", "_", os.path.basename(str(name or "")).strip())[:120]
    return n.strip(". ") or "file"


def check_grant(g, sig):
    """True if the grant is complete and signed by its owner."""
    need = ("gid", "owner", "to", "name", "size", "sha256", "chunk")
    return (isinstance(g, dict) and all(k in g for k in need) and isinstance(sig, str)
            and verify(str(g["owner"]), GRANT_PURPOSE + canonical(g), sig))


def pieces(size, chunk=CHUNK):
    return max(1, -(-int(size) // int(chunk)))


class FileGrants:
    """Lives in a mesh node: outgoing grants (my files for a contact) and incoming cards (files I may get)."""

    def __init__(self, node):
        self.node = node
        self.dir = os.path.join(node.data_dir, "files")
        for sub in ("out", "in"):
            os.makedirs(os.path.join(self.dir, sub), exist_ok=True)
        self.db_path = os.path.join(self.dir, "files.json")
        self.lock = threading.RLock()
        self.out, self.inc, self.cards, self.uploads = {}, {}, [], {}
        try:
            d = json.load(open(self.db_path, encoding="utf-8"))
            self.out, self.inc, self.cards = d.get("out", {}), d.get("in", {}), d.get("cards", [])
        except (OSError, ValueError):
            pass
        for e in self.inc.values():
            if e.get("state") == "loading":
                e["state"] = "queued"        # an interrupted download continues with the missing pieces
        self.running = False
        self.busy = set()

    # ---------- storage ----------
    def save(self):
        with self.lock:
            tmp = self.db_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"out": self.out, "in": self.inc, "cards": self.cards}, f)
            os.replace(tmp, self.db_path)

    def _out_path(self, gid):
        return os.path.join(self.dir, "out", gid + ".bin")

    def _part_path(self, gid):
        return os.path.join(self.dir, "in", gid + ".part")

    def downloads_dir(self):
        d = self.node.cfg.get("downloads") or os.path.join(self.dir, "downloads")
        os.makedirs(d, exist_ok=True)
        return d

    def start(self):
        if not self.running:
            self.running = True
            threading.Thread(target=self._loop, daemon=True).start()

    # ---------- owner: share a file with one contact ----------
    def begin(self, to, name, size, mime="", expiry="never"):
        if not self.node.may_talk(to) or to == self.node.signing_key.id:
            raise ValueError("Files can only be shared with a contact")
        size = int(size)
        if size < 0 or size > MAX_FILE:
            raise ValueError("This file is too large")
        if expiry not in EXPIRY:
            raise ValueError("Unknown expiry")
        up = random_bytes(8).hex()
        with self.lock:
            self.uploads[up] = {"to": to, "name": _safe_name(name), "size": size, "mime": str(mime or "")[:80],
                                "expiry": expiry, "got": 0, "sha": hashlib.sha256(), "path": self._out_path("up-" + up)}
        open(self.uploads[up]["path"], "wb").close()
        return {"up": up, "piece": PUT_MAX}

    def put(self, up, data):
        u = self.uploads.get(up)
        if not u:
            raise ValueError("Unknown upload")
        b = base64.b64decode(data) if isinstance(data, str) else bytes(data)
        if u["got"] + len(b) > u["size"]:
            raise ValueError("More data than announced")
        with open(u["path"], "ab") as f:
            f.write(b)
        u["sha"].update(b)
        u["got"] += len(b)
        return {"got": u["got"], "size": u["size"]}

    def finish(self, up):
        with self.lock:
            u = self.uploads.pop(up, None)
        if not u:
            raise ValueError("Unknown upload")
        if u["got"] != u["size"]:
            os.remove(u["path"])
            raise ValueError("The file did not arrive completely")
        return self._grant(u["to"], u["name"], u["size"], u["mime"], u["expiry"], u["path"], u["sha"].hexdigest())

    def share_path(self, to, path, expiry="never", mime=""):
        """Share a file that is already on this device (tests, desktop tools): the node keeps its own copy."""
        if not self.node.may_talk(to) or to == self.node.signing_key.id:
            raise ValueError("Files can only be shared with a contact")
        h, tmp = hashlib.sha256(), self._out_path("up-" + random_bytes(8).hex())
        with open(path, "rb") as src, open(tmp, "wb") as dst:
            for b in iter(lambda: src.read(1 << 20), b""):
                h.update(b)
                dst.write(b)
        return self._grant(to, _safe_name(path), os.path.getsize(tmp), mime, expiry, tmp, h.hexdigest())

    def _grant(self, to, name, size, mime, expiry, tmp, sha):
        if expiry not in EXPIRY:
            raise ValueError("Unknown expiry")
        k = self.node.signing_key
        t = int(time.time())
        g = {"v": 1, "gid": random_bytes(12).hex(), "owner": k.id, "to": to, "name": name, "size": int(size),
             "mime": mime, "sha256": sha, "chunk": CHUNK, "exp": t + EXPIRY[expiry] if EXPIRY[expiry] else 0, "t": t}
        sig = k.sign(GRANT_PURPOSE + canonical(g))
        os.replace(tmp, self._out_path(g["gid"]))
        with self.lock:
            self.out[g["gid"]] = {"grant": g, "sig": sig, "to_name": self.node.name_of(to), "state": "shared",
                                  "served": [], "t": t}
            self.cards.append({"to": to, "kind": "file_card", "gid": g["gid"]})
            self.save()
        self.node.event("files", f"File «{name}» ({size} B) shared with {self.node.name_of(to)}: only this contact can get it")
        threading.Thread(target=self._send_cards, daemon=True).start()
        return self.card_out(g["gid"])

    def revoke(self, gid):
        with self.lock:
            e = self.out.get(gid)
            if not e:
                raise ValueError("Unknown file")
            e["state"] = "revoked"
            e["revoked"] = int(time.time())
            self.cards = [c for c in self.cards if c["gid"] != gid]
            self.cards.append({"to": e["grant"]["to"], "kind": "file_revoke", "gid": gid})
            self.save()
        try:
            os.remove(self._out_path(gid))
        except OSError:
            pass
        self.node.event("files", f"Stopped sharing «{e['grant']['name']}»: nobody can get it any more")
        threading.Thread(target=self._send_cards, daemon=True).start()
        return self.card_out(gid)

    def _state_out(self, e):
        g = e["grant"]
        if e["state"] == "revoked":
            return "revoked"
        if g.get("exp") and time.time() > g["exp"]:
            return "expired"
        return "fetched" if len(set(e.get("served", []))) >= pieces(g["size"], g["chunk"]) else e["state"]

    def serve(self, a, sender, proven):
        """A piece of a granted file for its contact (destination of a "file" request). Returns (head, content)."""
        gid = str(a.get("gid", ""))
        with self.lock:
            e = self.out.get(gid)
        if not e:
            raise ValueError("No such file here")
        g = e["grant"]
        if not proven or sender != g["to"]:
            self.node.event("files", f"Request for «{g['name']}» refused: the card belongs to another contact")
            raise ValueError("This file is shared with another contact")
        st = self._state_out(e)
        if st == "revoked":
            raise ValueError("revoked: the owner stopped sharing this file")
        if st == "expired":
            raise ValueError("expired: this file is no longer shared")
        if not self.node.may_talk(sender):
            raise ValueError("revoked: no longer a contact")
        i = int(a.get("i", 0))
        n = pieces(g["size"], g["chunk"])
        if not 0 <= i < n:
            raise ValueError("No such piece")
        with open(self._out_path(gid), "rb") as f:
            f.seek(i * g["chunk"])
            raw = f.read(g["chunk"])
        with self.lock:
            if i not in e["served"]:
                e["served"].append(i)
                if len(e["served"]) == n:
                    self.node.event("files", f"{e['to_name']} downloaded «{g['name']}»")
                    self.save()
        return {"gid": gid, "i": i, "n": n, "piece_sha": hashlib.sha256(raw).hexdigest()}, raw

    # ---------- contact: cards and revocations ----------
    def take_card(self, a, sender, proven):
        g, sig = a.get("grant"), a.get("sig")
        if not proven or not check_grant(g, sig) or g["owner"] != sender or g["to"] != self.node.signing_key.id:
            raise ValueError("Card not valid")
        if not self.node.may_talk(sender):
            raise ValueError("Cards only from contacts")
        with self.lock:
            if g["gid"] not in self.inc:
                self.inc[g["gid"]] = {"grant": g, "sig": sig, "from_name": str(a.get("from_name") or self.node.name_of(sender))[:40],
                                      "state": "offered", "have": [], "cost": 0, "t": int(time.time())}
                self.save()
                self.node.event("files", f"{self.inc[g['gid']]['from_name']} shared «{g['name']}» ({g['size']} B) with you")
        return {"taken": True}

    def take_revoke(self, a, sender, proven):
        gid = str(a.get("gid", ""))
        with self.lock:
            e = self.inc.get(gid)
            if not proven or not e or e["grant"]["owner"] != sender:
                raise ValueError("Unknown file")
            if not verify(sender, REVOKE_PURPOSE + gid.encode(), str(a.get("sig", ""))):
                raise ValueError("Revocation not signed")
            if e["state"] != "done":
                e["state"] = "revoked"
                self._drop_part(gid)
            e["revoked"] = True
            self.save()
        return {"taken": True}

    def pull(self, gid):
        """The contact taps «Get»: download now, or as soon as the owner is reachable."""
        with self.lock:
            e = self.inc.get(gid)
            if not e:
                raise ValueError("Unknown file")
            if e["state"] in ("offered", "failed", "queued"):
                e["state"], e["note"] = "queued", ""
                self.save()
        threading.Thread(target=self._pull_once, args=(gid,), daemon=True).start()
        return self.card_in(gid)

    def remove(self, gid):
        with self.lock:
            e = self.inc.pop(gid, None)
            if e is None:
                raise ValueError("Unknown file")
            self._drop_part(gid)
            self.save()
        return {"removed": gid}

    def _drop_part(self, gid):
        for p in (self._part_path(gid), self._part_path(gid) + ".json"):
            try:
                os.remove(p)
            except OSError:
                pass

    def _owner_route(self, owner):
        r = self.node.routes_for("send", {"type": "file", "node": owner}, CHUNK)
        return r.get("chosen"), r

    def _pull_once(self, gid):
        with self.lock:
            if gid in self.busy:
                return
            self.busy.add(gid)
        try:
            self._pull(gid)
        finally:
            with self.lock:
                self.busy.discard(gid)

    def _pull(self, gid):
        e = self.inc.get(gid)
        if not e or e["state"] not in ("queued", "loading"):
            return
        g = e["grant"]
        if g.get("exp") and time.time() > g["exp"]:
            e["state"] = "expired"
            self._drop_part(gid)
            return self.save()
        # the common transfer layer (mesh/transfer.py): checked pieces in <gid>.part, their list in <gid>.part.json
        pf = transfer.PieceFile(self._part_path(gid)[:-len(".part")], g["size"], g["sha256"], g["chunk"])
        e["have"] = sorted(pf.have)
        try:
            for i in pf.missing():
                w, r = self._owner_route(g["owner"])
                if not w:
                    e["state"] = "queued"
                    e["note"] = r.get("note") or ""
                    return self.save()
                dest_price = w["rate"] - sum(int(self.node.topo[h].get("price", 0)) for h in w["hops"][:-1])
                e["state"] = "loading"
                try:
                    head, raw, stat = self.node.request(w["hops"], max(0, dest_price), {"kind": "file", "gid": gid, "i": i},
                                                        g["chunk"] + 4096, time_limit=60)
                except Exception as ex:   # noqa: BLE001 - link gone, timeout: wait and continue later
                    e["state"], e["note"] = "queued", str(ex)[:200]
                    return self.save()
                if not head.get("ok"):
                    t = str(head.get("text", ""))
                    if t.startswith(("revoked", "expired")) or "another contact" in t:
                        e["state"] = "revoked" if not t.startswith("expired") else "expired"
                        e["note"] = t
                        pf.drop()
                        return self.save()
                    e["state"], e["note"] = "queued", t[:200]
                    return self.save()
                if not pf.put(i, raw, head.get("piece_sha")):
                    e["state"], e["note"] = "queued", "A piece arrived damaged, it is fetched again"
                    return self.save()
                with self.lock:
                    e["have"].append(i)
                    e["cost"] = e.get("cost", 0) + int(stat.get("cost", 0))
                    e["route"] = stat.get("route")
                    e["relays"] = max(0, len(w["hops"]) - 1)
                    if len(e["have"]) % 16 == 0:
                        self.save()
        finally:
            pf.save()   # the pieces that arrived count at the next attempt, also when this one ends early
        path = pf.finish()
        if not path:
            e["state"], e["have"], e["note"] = "queued", [], "The file did not match its card, it is fetched again"
            return self.save()
        final = self._free_name(g["name"])
        os.replace(path, final)
        e.update(state="done", path=final, note="", done=int(time.time()))
        self.save()
        self.node.event("files", f"«{g['name']}» from {e['from_name']} downloaded ({g['size']} B, cost {e['cost']} BYTE)",
                        cost=e["cost"])

    def _free_name(self, name):
        d = self.downloads_dir()
        base, ext = os.path.splitext(name)
        p, n = os.path.join(d, name), 1
        while os.path.exists(p):
            n += 1
            p = os.path.join(d, f"{base} ({n}){ext}")
        return p

    def data(self, gid, off=0, n=PUT_MAX):
        """A piece of a downloaded (or own) file for the app's «Save» (base64)."""
        e = self.inc.get(gid)
        path = e.get("path") if e and e.get("state") == "done" else None
        if not path and gid in self.out and self.out[gid]["state"] != "revoked":
            path = self._out_path(gid)
        if not path or not os.path.exists(path):
            raise ValueError("The file is not on this device")
        with open(path, "rb") as f:
            f.seek(int(off))
            b = f.read(min(int(n), PUT_MAX))
        return {"data": base64.b64encode(b).decode(), "off": int(off), "size": os.path.getsize(path)}

    # ---------- delivery of cards / revocations, automatic download ----------
    def _send_cards(self):
        with self.lock:
            todo = list(self.cards)
        for c in todo:
            e = self.out.get(c["gid"])
            if not e:
                continue
            g = e["grant"]
            if c["kind"] == "file_card":
                req = {"kind": "file_card", "grant": g, "sig": e["sig"], "from_name": self.node.name}
            else:
                req = {"kind": "file_revoke", "gid": g["gid"],
                       "sig": self.node.signing_key.sign(REVOKE_PURPOSE + g["gid"].encode())}
            w, r = self._owner_route(g["to"])
            if not w:
                e["card_note"] = r.get("note") or "No route to this contact"
                continue
            try:
                head, _, _ = self.node.request(w["hops"], 0, req, 4096, time_limit=20)
            except Exception as ex:   # noqa: BLE001 - not reachable now, again in a moment
                e["card_note"] = str(ex)[:200]
                continue
            if not head.get("ok"):
                e["card_note"] = str(head.get("text", ""))[:200]
            if head.get("ok") or "Unknown file" in str(head.get("text", "")):
                with self.lock:
                    if c in self.cards:
                        self.cards.remove(c)
                    e["card"] = "delivered" if c["kind"] == "file_card" else e.get("card")
                    self.save()

    def _loop(self):
        while self.running and getattr(self.node, "running", True):
            try:
                if self.cards:
                    self._send_cards()
                for gid, e in list(self.inc.items()):
                    if e["state"] in ("queued", "loading") and gid not in self.busy:
                        threading.Thread(target=self._pull_once, args=(gid,), daemon=True).start()
            except Exception:   # noqa: BLE001 - never stop the loop
                pass
            time.sleep(LOOP_S)

    # ---------- views for the app ----------
    def _online(self, dev):
        t = (self.node.topo.get(dev) or {}).get("time", 0)
        return dev in self.node.links or time.time() - t < 20

    def card_out(self, gid):
        e = self.out[gid]
        g = e["grant"]
        n = pieces(g["size"], g["chunk"])
        return {"gid": gid, "mine": True, "peer": g["to"], "peer_name": e.get("to_name") or self.node.name_of(g["to"]),
                "name": g["name"], "size": g["size"], "mime": g["mime"], "exp": g["exp"], "t": e["t"],
                "state": self._state_out(e), "card": e.get("card", "waiting"), "note": e.get("card_note", ""),
                "fetched": round(100 * len(set(e.get("served", []))) / n)}

    def card_in(self, gid):
        e = self.inc[gid]
        g = e["grant"]
        n = pieces(g["size"], g["chunk"])
        st = e["state"]
        if st in ("offered", "queued") and g.get("exp") and time.time() > g["exp"]:
            st = "expired"
        return {"gid": gid, "mine": False, "peer": g["owner"], "peer_name": e["from_name"], "name": g["name"],
                "size": g["size"], "mime": g["mime"], "exp": g["exp"], "t": e["t"], "state": st,
                "owner_online": self._online(g["owner"]), "pct": 100 if st == "done" else round(100 * len(e["have"]) / n),
                "cost": e.get("cost", 0), "relays": e.get("relays"), "note": e.get("note", ""),
                "saved_as": os.path.basename(e["path"]) if e.get("path") else ""}

    def view(self, peer=None):
        out = [self.card_out(g) for g in list(self.out) if not peer or self.out[g]["grant"]["to"] == peer]
        inc = [self.card_in(g) for g in list(self.inc) if not peer or self.inc[g]["grant"]["owner"] == peer]
        return {"files": sorted(out + inc, key=lambda c: c["t"]), "expiry": list(EXPIRY), "piece": PUT_MAX}

    def api(self, method, path, d):
        p = path[len("/api/files"):].strip("/")
        if method == "GET" or p == "":
            return self.view(d.get("peer"))
        if p == "begin":
            return self.begin(str(d["to"]), d.get("name", ""), d["size"], d.get("mime", ""), d.get("expiry", "never"))
        if p == "put":
            return self.put(str(d["up"]), d["data"])
        if p == "finish":
            return self.finish(str(d["up"]))
        if p == "revoke":
            return self.revoke(str(d["gid"]))
        if p == "pull":
            return self.pull(str(d["gid"]))
        if p == "remove":
            return self.remove(str(d["gid"]))
        if p == "data":
            return self.data(str(d["gid"]), int(d.get("off", 0)), int(d.get("n", PUT_MAX)))
        raise ValueError("unknown request")
