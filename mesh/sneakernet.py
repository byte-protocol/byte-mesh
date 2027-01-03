"""BYTE by USB stick ("sneakernet"): sealed messages travel on a removable drive (or any folder), no network at all.

Layout on the stick (a plain folder, any file system):

  BYTE/<folder>/<id>.byte     one sealed message; <folder> = tag of the recipient (hash of its X25519 key, 16 hex),
                              so a finder of the stick does not learn whose messages these are
  BYTE/cards/<node id>.json   signed address cards: a node met only by stick can be written to next time
  BYTE/done/<id>              empty marker: delivered, every carrier drops that message from its bag

A message = seal(recipient X25519, sender id + Ed25519 signature + body) as in mesh/sms.py, own purpose "BYTE-stick":
only the recipient can open it and see who wrote it; a changed byte fails. id = SHA-256 of the sealed bytes (dedupe).

Sync (when a stick is plugged in and the way is on, or on demand):
  1. import: open every file in the own folder, add it to the chat, remember the id, delete the file, leave a done marker
  2. carry: copy files for other nodes into the own bag (data_dir/stick-bag), store and forward like a relay
  3. write: put every bag file (own outgoing and carried) on the stick unless it is there or was delivered
Bag limits: BAG_FILES files, BAG_BYTES bytes, BAG_DAYS days (oldest go first). Nothing is plaintext on the stick.

The way is off until the owner switches it on (app button, POST /api/stick, or cfg "stick_on"): a node never writes
onto a stick nobody asked it to use. Removable drives: Windows GetDriveTypeW == 2 (DRIVE_REMOVABLE), Linux mount points under /media/$USER, /run/media/$USER
and /media. More folders: cfg "stick_folders" (tests, a shared folder, a memory card).
"""
import ctypes
import json
import os
import string
import sys
import threading
import time

from . import address
from .crypto import CryptoError, Sealer, hkdf, seal, sha, verify

PURPOSE = b"BYTE-stick"
ROOT = "BYTE"
EXT = ".byte"
MAX_MESSAGE = 64 * 1024
BAG_FILES = 500
BAG_BYTES = 50 * 1024 * 1024
BAG_DAYS = 14
WATCH_EVERY = 5


def folder_of(pub_hex: str) -> str:
    return hkdf(bytes.fromhex(pub_hex), b"BYTE-stick-folder", 8).hex()


def pack_message(sender_signing, to_pub_hex: str, body: bytes) -> bytes:
    sig = bytes.fromhex(sender_signing.sign(b"BYTE-stick|" + bytes.fromhex(to_pub_hex) + body))
    return seal(to_pub_hex, bytes.fromhex(sender_signing.id) + sig + body, PURPOSE)


def open_message(sealer: Sealer, data: bytes):
    """-> (sender id hex, body). CryptoError when not for us, tampered with or wrongly signed."""
    clear = sealer.open(data, PURPOSE)
    if len(clear) < 96:
        raise CryptoError("message too short")
    sender, sig, body = clear[:32].hex(), clear[32:96], clear[96:]
    if not verify(sender, b"BYTE-stick|" + bytes.fromhex(sealer.pub) + body, sig.hex()):
        raise CryptoError("invalid signature")
    return sender, body


def message_id(sealed: bytes) -> str:
    return sha(b"BYTE-stick-id", sealed)[:16].hex()


def removable_drives() -> list:
    """Roots of plugged-in removable drives (USB sticks, SD cards)."""
    out = []
    if sys.platform == "win32":
        try:
            k = ctypes.windll.kernel32
            mask = k.GetLogicalDrives()
            for i, letter in enumerate(string.ascii_uppercase):
                if mask >> i & 1:
                    root = f"{letter}:\\"
                    if k.GetDriveTypeW(ctypes.c_wchar_p(root)) == 2 and os.path.isdir(root):
                        out.append(root)
        except (AttributeError, OSError):
            pass
    else:
        user = os.environ.get("USER") or ""
        for base in (f"/media/{user}", f"/run/media/{user}", "/media"):
            try:
                for n in sorted(os.listdir(base)):
                    p = os.path.join(base, n)
                    if os.path.ismount(p) and p not in out:
                        out.append(p)
            except OSError:
                pass
    return out


def _ok_name(n, ext=EXT):
    stem = n[:-len(ext)] if n.endswith(ext) else ""
    return len(stem) == 32 and all(c in "0123456789abcdef" for c in stem)


class Stick:
    """The USB-stick way of one node."""

    def __init__(self, node):
        self.node = node
        self.bag = os.path.join(node.data_dir, "stick-bag")
        self.path = os.path.join(node.data_dir, "stick.json")
        self.lock = threading.Lock()
        self.d = {"on": bool(node.cfg.get("stick_on", False)), "seen": {}, "last": None}   # off until the owner taps
        try:
            with open(self.path, encoding="utf-8") as f:
                self.d.update(json.load(f))
        except (OSError, ValueError):
            pass
        self.my_folder = folder_of(node.sealer.pub)
        self._known_roots = set()
        self._watching = False

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.d, f)
        os.replace(tmp, self.path)

    def roots(self):
        extra = [p for p in self.node.cfg.get("stick_folders", []) if os.path.isdir(p)]
        return removable_drives() + [p for p in extra if p not in removable_drives()]

    # ---------- send ----------
    def recipient(self, to):
        """Node id or X25519 key -> (X25519 key, name). Looks in offers and address cards (also cards from sticks)."""
        to = str(to).strip().lower()
        n = self.node
        a = n.topo.get(to) or n.known_offers.get(to)
        if a:
            return a["x"], a.get("name") or to[:8]
        c = n.directory.card_of(to)
        if c:
            return c["x"], to[:8]
        if len(to) == 64 and all(ch in "0123456789abcdef" for ch in to):
            return to, to[:8]      # taken as the X25519 key itself
        raise ValueError("unknown recipient")

    def send(self, to, text):
        """Seal a message into the bag; it goes onto the next stick (at once if one is plugged in and the way is on)."""
        pub, name = self.recipient(to)
        body = json.dumps({"text": str(text)[:2000], "name": self.node.name, "t": int(time.time())},
                          ensure_ascii=False).encode()
        sealed = pack_message(self.node.signing_key, pub, body)
        mid = message_id(sealed)
        self._bag_put(folder_of(pub), mid, sealed)
        with self.node.lock:
            self.node.chat.append({"seq": mid[:8], "time": time.strftime("%H:%M:%S"), "direction": "out", "peer": name,
                                   "peer_id": to, "text": str(text)[:2000], "state": "waiting for a USB stick"})
        r = {"state": "queued", "id": mid, "folder": folder_of(pub)}
        if self.d["on"] and self.roots():
            r["sync"] = self.sync()
        return r

    def _bag_put(self, folder, mid, data):
        p = os.path.join(self.bag, folder)
        os.makedirs(p, exist_ok=True)
        f = os.path.join(p, mid + EXT)
        if not os.path.exists(f):
            with open(f + ".tmp", "wb") as h:
                h.write(data)
            os.replace(f + ".tmp", f)

    def _bag_files(self):
        out = []
        if os.path.isdir(self.bag):
            for folder in os.listdir(self.bag):
                p = os.path.join(self.bag, folder)
                if os.path.isdir(p):
                    for n in os.listdir(p):
                        if _ok_name(n):
                            f = os.path.join(p, n)
                            out.append((os.path.getmtime(f), os.path.getsize(f), folder, n[:-len(EXT)], f))
        return sorted(out)

    def _bag_trim(self):
        files, t = self._bag_files(), time.time()
        total = sum(x[1] for x in files)
        for x in list(files):
            if t - x[0] > BAG_DAYS * 86400 or len(files) > BAG_FILES or total > BAG_BYTES:
                try:
                    os.remove(x[4])
                except OSError:
                    pass
                files.remove(x)
                total -= x[1]

    # ---------- sync ----------
    def sync(self, root=None):
        """Import, carry and write on every plugged-in stick (or one root). -> counts per stick."""
        if not self.d["on"]:
            return {"state": "off", "line": "USB stick way is off"}
        roots = [root] if root else self.roots()
        if not roots:
            return {"state": "none", "line": "No USB stick plugged in"}
        res = []
        with self.lock:
            for r in roots:
                try:
                    res.append(self._sync_one(r))
                except OSError as e:
                    res.append({"root": r, "error": str(e)})
            self.d["last"] = {"time": int(time.time()), "result": res}
            self._save()
        got = sum(x.get("received", 0) for x in res)
        line = f"Synced: {got} new, {sum(x.get('written', 0) for x in res)} written, {sum(x.get('carried', 0) for x in res)} carried"
        self.node.event("stick", line)
        return {"state": "done", "line": line, "sticks": res}

    def _sync_one(self, root):
        n = self.node
        base = os.path.join(root, ROOT)
        os.makedirs(base, exist_ok=True)
        c = {"root": root, "received": 0, "duplicate": 0, "unreadable": 0, "carried": 0, "written": 0, "cards": 0, "done": 0}
        # address cards both ways: met only by stick, still writable next time
        cards = os.path.join(base, "cards")
        os.makedirs(cards, exist_ok=True)
        for name in os.listdir(cards):
            try:
                with open(os.path.join(cards, name), encoding="utf-8") as f:
                    k = json.load(f)
                if address.card_valid(k) and k["id"] != n.signing_key.id and not n.directory.card_of(k["id"]):
                    n.directory.add(k)
                    c["cards"] += 1
            except (OSError, ValueError, KeyError, TypeError):
                pass
        mine = os.path.join(cards, n.signing_key.id + ".json")
        if not os.path.exists(mine):
            with open(mine, "w", encoding="utf-8") as f:
                json.dump(n.card, f)
        # delivered markers: forget those messages everywhere (bag and stick), old markers go after BAG_DAYS
        done = os.path.join(base, "done")
        os.makedirs(done, exist_ok=True)
        for name in os.listdir(done):
            f = os.path.join(done, name)
            if len(name) != 32:
                continue
            if time.time() - os.path.getmtime(f) > BAG_DAYS * 86400:
                self._remove(f)
                continue
            if name not in self.d["seen"]:
                self.d["seen"][name] = int(time.time())
                c["done"] += 1
        for _, _, folder, mid, f in self._bag_files():
            if mid in self.d["seen"]:
                self._remove(f)
        # 1. import own folder, 2. carry the others
        for folder in os.listdir(base):
            p = os.path.join(base, folder)
            if folder in ("cards", "done") or not os.path.isdir(p) or len(folder) != 16:
                continue
            for name in os.listdir(p):
                if not _ok_name(name):
                    continue
                f = os.path.join(p, name)
                mid = name[:-len(EXT)]
                if os.path.getsize(f) > MAX_MESSAGE:
                    continue
                if folder != self.my_folder:
                    if mid in self.d["seen"]:
                        self._remove(f)       # delivered elsewhere already
                    elif not os.path.exists(os.path.join(self.bag, folder, name)):
                        with open(f, "rb") as h:
                            self._bag_put(folder, mid, h.read())
                        c["carried"] += 1
                    continue
                if mid in self.d["seen"]:
                    c["duplicate"] += 1
                    self._remove(f)
                    open(os.path.join(done, mid), "wb").close()
                    continue
                with open(f, "rb") as h:
                    data = h.read()
                if message_id(data) != mid:
                    c["unreadable"] += 1
                    continue
                try:
                    sender, body = open_message(n.sealer, data)
                    m = json.loads(body.decode("utf-8"))
                except (CryptoError, ValueError, UnicodeDecodeError):
                    c["unreadable"] += 1      # same folder tag, other key, or damaged: leave it lying
                    continue
                self.d["seen"][mid] = int(time.time())
                with n.lock:
                    n.chat.append({"seq": mid[:8], "time": time.strftime("%H:%M:%S"), "direction": "in",
                                   "peer": str(m.get("name") or "USB stick")[:40], "peer_id": sender,
                                   "text": str(m.get("text", ""))[:2000], "state": "received via USB stick", "id": mid,
                                   "written": m.get("t")})
                c["received"] += 1
                self._remove(f)
                open(os.path.join(done, mid), "wb").close()
        # 3. write the bag
        self._bag_trim()
        for _, _, folder, mid, f in self._bag_files():
            if folder == self.my_folder or mid in self.d["seen"]:
                continue
            dst = os.path.join(base, folder, mid + EXT)
            if not os.path.exists(dst):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(f, "rb") as h:
                    data = h.read()
                with open(dst + ".tmp", "wb") as h:
                    h.write(data)
                os.replace(dst + ".tmp", dst)
                c["written"] += 1
        if len(self.d["seen"]) > 5000:      # oldest ids go first
            self.d["seen"] = dict(sorted(self.d["seen"].items(), key=lambda x: x[1])[-4000:])
        return c

    def _remove(self, f):
        try:
            os.remove(f)
        except OSError:
            pass

    # ---------- state, switch, watcher ----------
    def state(self):
        roots = self.roots()
        bag = self._bag_files()
        out = sum(1 for x in bag if x[2] != self.my_folder)
        if not self.d["on"]:
            line = "Off · tap to use USB sticks"
        elif not roots:
            line = "No USB stick plugged in" + (f" · {out} waiting" if out else "")
        else:
            line = f"USB stick ready ({len(roots)})" + (f" · {out} waiting" if out else "")
        return {"on": self.d["on"], "present": bool(roots), "sticks": roots, "waiting": out, "line": line,
                "folder": self.my_folder, "last": self.d.get("last")}

    def set_on(self, on):
        with self.lock:
            self.d["on"] = bool(on)
            self._save()
        if on and self.roots():
            self.sync()
        return self.state()

    def start_watch(self):
        """Background: a newly plugged-in stick is synced once (only in a real node process)."""
        if self._watching:
            return
        self._watching = True

        def loop():
            while self.node.running:
                try:
                    now = set(self.roots())
                    for r in now - self._known_roots:
                        if self.d["on"]:
                            self.sync(r)
                    self._known_roots = now
                except Exception as e:  # noqa: BLE001 - the watcher must never stop the node
                    self.node.event("stick", f"USB stick: {e}")
                time.sleep(WATCH_EVERY)
        threading.Thread(target=loop, daemon=True).start()
