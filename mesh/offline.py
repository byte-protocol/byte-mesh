"""BYTE files: a sealed message or an offline payment as ONE portable file (USB stick, memory card, sound, anything).

The «USB stick» way of the app: «sealed messages travel on a stick or memory card, no network at all». A device packs a
message or a payment into a `.byte` file, the file travels however it likes, the recipient opens it. Other transports
(sound, ultrasound) carry the very same bytes.

Envelope (compact bytes, version 1):

    b"BYTE1" | version (1 byte) | kind (1 byte: 1 message, 2 payment) | tag (8 bytes) | sealed

- tag = 8 bytes derived from the recipient's X25519 key (as the folders of mesh/sneakernet.py): a carrier can tell
  whether a file is for a device it meets, a finder of the stick does not learn whose file it is.
- sealed = crypto.seal(recipient X25519, sender id 32 | Ed25519 signature 64 | body, PURPOSE): the same primitives as the
  stick folders and the SMS way (X25519 + ChaCha20-Poly1305, Ed25519 inside the seal). Nothing is plaintext; a changed
  byte is refused. The signature covers the recipient key, the kind byte and the body.
- body (JSON): {"k": "message"|"payment", "t", "name", "card" (sender's signed address card), "account" (sender's wallet),
  "text"} or {..., "receipt", "context", "cert"}: a payment is the signed receipt of the ledger (Ledger.pay), its purse
  history and a certificate when the payer had one. No rule is new: the recipient takes it exactly like a payment that
  came over a link (Node._accept_payment): with a chip or a certificate it is secure, otherwise an OFFLINE payment that
  the existing online check makes secure later (check_waiting, pay_status).
- id = SHA-256 of the whole envelope (16 bytes hex): the same file twice is a no-op.

A file for another device is kept (data_dir/offline-carry, CARRY_FILES, CARRY_BYTES, CARRY_DAYS) and handed on over the
normal send path (request kind KIND) as soon as a device with that tag is in reach: store and forward.

API (owner only, mesh/apps.py OWNER_ONLY):
    POST /api/offline/pack   {kind: "message"|"payment", to, text | amount (units), note?, gift?}  -> {data: base64, bytes, name, id, kind, to}
    POST /api/offline/unpack {data: base64}                                          -> {kind, from, from_id, result, line}
"""
import base64
import binascii
import json
import os
import re
import threading
import time

from . import address, balance, sneakernet, units
from .crypto import CryptoError, seal, sha, verify

MAGIC = b"BYTE1"
VERSION = 1
KINDS = {1: "message", 2: "payment"}
KIND_BYTES = {v: k for k, v in KINDS.items()}
PURPOSE = b"BYTE-file-1"
HEAD = len(MAGIC) + 2 + 8
MAX_ENVELOPE = 256 * 1024
KIND = "offline_file"          # request kind of the store-and-forward hand-over (Node request dispatch)
CARRY_FILES = 200
CARRY_BYTES = 20 * 1024 * 1024
CARRY_DAYS = 14
FORWARD_EVERY = 15
SEEN_MAX = 5000
EXT = ".byte"


class OfflineError(ValueError):
    """A clear, plain-English reason (the app shows it as it is)."""


def tag_of(x_pub_hex: str) -> bytes:
    return bytes.fromhex(sneakernet.folder_of(x_pub_hex))


def envelope_id(data: bytes) -> str:
    return sha(b"BYTE-file-id", data)[:16].hex()


def _signed_text(kind_b: int, to_pub_hex: str, body: bytes) -> bytes:
    return b"BYTE-file|" + bytes([VERSION, kind_b]) + bytes.fromhex(to_pub_hex) + body


def build(signing, to_pub_hex: str, kind: str, body: dict) -> bytes:
    kb = KIND_BYTES[kind]
    raw = json.dumps(dict(body, k=kind), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    sig = bytes.fromhex(signing.sign(_signed_text(kb, to_pub_hex, raw)))
    sealed = seal(to_pub_hex, bytes.fromhex(signing.id) + sig + raw, PURPOSE)
    return MAGIC + bytes([VERSION, kb]) + tag_of(to_pub_hex) + sealed


def parse_head(data: bytes):
    """-> (kind, tag hex). OfflineError when this is no BYTE file."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < HEAD + 48 or not data.startswith(MAGIC):
        raise OfflineError("This is not a BYTE file")
    if data[len(MAGIC)] != VERSION:
        raise OfflineError("This BYTE file comes from a newer version: update BYTE to open it")
    kind = KINDS.get(data[len(MAGIC) + 1])
    if kind is None:
        raise OfflineError("This BYTE file holds something this version does not know")
    if len(data) > MAX_ENVELOPE:
        raise OfflineError("This BYTE file is too big")
    return kind, data[len(MAGIC) + 2:HEAD].hex()


def open_envelope(sealer, data: bytes):
    """-> (kind, sender id, body dict). OfflineError when it is not for this key, changed or wrongly signed."""
    kind, _ = parse_head(data)
    try:
        clear = sealer.open(bytes(data[HEAD:]), PURPOSE)
    except CryptoError:
        raise OfflineError("This BYTE file was changed or damaged: it cannot be opened") from None
    if len(clear) < 96:
        raise OfflineError("This BYTE file was changed or damaged: it cannot be opened")
    sender, sig, raw = clear[:32].hex(), clear[32:96].hex(), clear[96:]
    if not verify(sender, _signed_text(KIND_BYTES[kind], sealer.pub, raw), sig):
        raise OfflineError("This BYTE file was changed or damaged: the sender's signature does not match")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise OfflineError("This BYTE file was changed or damaged: it cannot be read") from None
    if not isinstance(body, dict) or body.get("k") != kind:
        raise OfflineError("This BYTE file was changed or damaged: its kind does not match")
    return kind, sender, body


def decode(data) -> bytes:
    """base64 (standard or URL-safe, line breaks allowed) -> bytes."""
    if not isinstance(data, str):
        raise OfflineError("data: the file as base64 text")
    s = re.sub(r"\s+", "", data)
    if s.lower().startswith("byte-file:"):
        s = s[10:]
    try:
        s = s.replace("-", "+").replace("_", "/")
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise OfflineError("This is not a BYTE file") from None


class Offline:
    """BYTE files of one node: pack, unpack, carry for others."""

    def __init__(self, node):
        self.node = node
        self.path = os.path.join(node.data_dir, "offline.json")
        self.carry_dir = os.path.join(node.data_dir, "offline-carry")
        self.lock = threading.RLock()       # offline.json (seen, peers): held only for short updates
        self.fwd_lock = threading.Lock()    # one hand-over round at a time; never held by pack/unpack (W11: a pack hung
                                            # behind a hand-over that waited up to 30 s for a slow link)
        self.d = {"seen": {}, "peers": {}}   # seen: envelope id -> time; peers: node id -> {x, account, name}
        try:
            with open(self.path, encoding="utf-8") as f:
                self.d.update(json.load(f))
        except (OSError, ValueError):
            pass
        self._running = False

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.d, f)
        os.replace(tmp, self.path)

    def _remember(self, nid, x, account, name):
        if not (isinstance(nid, str) and isinstance(x, str) and len(x) == 64):
            return
        p = self.d["peers"]
        p.pop(nid, None)
        p[nid] = {"x": x, "account": account if isinstance(account, str) else None, "name": str(name or "")[:40]}
        while len(p) > 500:
            p.pop(next(iter(p)))

    # ---------- recipient ----------
    def recipient(self, to):
        """Node id or @name -> {id, x, account, name}. Known from the network map, earlier offers, address cards, contacts
        or an earlier BYTE file: a device met once can be written to and paid by file later, with no network at all."""
        n = self.node
        to = str(to or "").strip()
        if not to:
            raise OfflineError("Choose who gets it")
        if to.startswith("@"):
            try:
                r = n.names.resolve(to)
            except Exception:   # noqa: BLE001
                r = {}
            wallets = [t.get("value") for t in (r.get("targets") or []) if t.get("kind") == "wallet"]
            nid = None
            for w in wallets:
                nid = next((i for i, a in list(n.topo.items()) + list(n.known_offers.items()) if a.get("account") == w), None)
                nid = nid or next((i for i, p in self.d["peers"].items() if p.get("account") == w), None)
                nid = nid or next((i for i, c in n.contact_book.items.items() if c.get("account") == w), None)
                if nid:
                    break
            if not nid:
                raise OfflineError(f"{to} is not known on this device yet: meet once over BYTE, then files work offline")
            to = nid
        to = to.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", to):
            raise OfflineError("Unknown recipient")
        if to == n.signing_key.id:
            raise OfflineError("This is your own device")
        a = n.topo.get(to) or n.known_offers.get(to) or {}
        p = self.d["peers"].get(to) or {}
        c = n.directory.card_of(to) or {}
        book = n.contact_book.items.get(to) or {}
        x = a.get("x") or p.get("x") or c.get("x")
        if not x:
            raise OfflineError("This device is not known here yet: meet once over BYTE, then files work offline")
        account = a.get("account") or p.get("account") or book.get("account")
        name = a.get("name") or book.get("name") or p.get("name") or to[:8]
        return {"id": to, "x": x, "account": account, "name": name}

    def _me(self):
        n = self.node
        return {"name": n.name, "card": n.card, "account": n.account.id, "t": int(time.time())}

    def _nick(self, account, fallback):
        try:
            h = self.node.names.nick_of_wallet(account) if account else ""
        except Exception:   # noqa: BLE001
            h = ""
        return h or fallback

    # ---------- pack ----------
    def pack(self, kind, to, text=None, amount=None, note=None, gift=False):
        n = self.node
        if isinstance(amount, str) and amount.strip().isdigit():   # the app sends units as digits (exact above 2^53)
            amount = int(amount.strip())
        if kind not in KIND_BYTES:
            raise OfflineError("kind: message or payment")
        r = self.recipient(to)
        if kind == "message":
            text = str(text or "").strip()
            if not text:
                raise OfflineError("Write a message first")
            if n.contact_book.is_blocked(r["id"]):
                raise OfflineError("You blocked this person: unblock them under Contacts first")
            if not n.may_talk(r["id"]):
                raise OfflineError("Chat only with contacts: send a contact request first")
            text = text[:2000]
            mid = os.urandom(6).hex()
            data = build(n.signing_key, r["x"], "message", dict(self._me(), text=text, mid=mid))
            eid = envelope_id(data)
            with n.lock:
                n.chat.append({"seq": os.urandom(4).hex(), "mid": mid, "time": time.strftime("%H:%M:%S"), "direction": "out",
                               "peer": r["name"], "peer_id": r["id"], "text": text, "state": "saved to a BYTE file",
                               "file": eid})
            n._save_chat()
            n.event("chat", f"Message to {r['name']} saved to a BYTE file ({len(data)} B)")
        else:
            if not n.ledger:
                raise OfflineError("no balance ledger")
            if not r["account"]:
                raise OfflineError("The wallet of this device is not known here yet: meet once over BYTE first")
            if n.contact_book.is_blocked(r["id"]):
                raise OfflineError("You blocked this person: unblock them under Contacts to send BYTE")
            if type(amount) is not int or amount < units.MIN_RECEIPT:
                raise OfflineError(f"The smallest amount is {units.fmt(units.MIN_RECEIPT)} BYTE")
            note = re.sub(r"\s+", " ", str(note or "")).strip()[:80]
            if note and (":" in note[:5] or note.startswith(("relay", "reward", "name", "renew"))):
                raise OfflineError("The note must not look like a system reference")
            try:
                q = n.ledger.pay(r["account"], amount, f"note:{note}" if note else "")
            except balance.Rejected as e:
                raise OfflineError(str(e)) from None
            n.save_ledger()
            ctx = n.ledger.context(q)
            cert = None
            if n.ledger.committee_active() and n.links:   # online right now: the certificate makes it secure at once
                try:
                    cert = n.collect_cert(q)
                except Exception:   # noqa: BLE001
                    cert = None
            data = build(n.signing_key, r["x"], "payment",
                         dict(self._me(), receipt=q, context=ctx, gift=bool(gift), **({"cert": cert} if cert else {})))
            eid = envelope_id(data)
            rid = balance.receipt_id(q)
            with n.lock:
                n.counters["gifted_out" if gift else "payments_out"] += amount
            n.pay_out[rid] = {"to": r["name"], "to_node": r["id"], "amount": amount, "t": time.time(),
                              "state": balance.OFFLINE, "gift": bool(gift), "text": "saved to a BYTE file", "cost": 0,
                              "file": eid, **({"note": note} if note else {})}
            n.save_payments()
            n.event("gift_out" if gift else "sent", f"{'Gift' if gift else 'Payment'} {units.fmt(amount)} to {r['name']} saved to a BYTE file: offline payment, not "
                            f"confirmed yet" + (f" · «{note}»" if note else ""),
                    amount=amount, state=balance.OFFLINE, rid=rid, **({"note": note} if note else {}))
            n._spread([q])
        with self.lock:
            self._remember(r["id"], r["x"], r["account"], r["name"])
            self.d["seen"][eid] = int(time.time())   # my own file coming back to me is no news
            self._save()
        safe = re.sub(r"[^A-Za-z0-9_-]+", "-", str(r["name"]).lstrip("@")).strip("-")[:24] or "device"
        return {"data": base64.b64encode(data).decode(), "bytes": len(data), "id": eid, "kind": kind,
                "to": r["name"], "to_id": r["id"],
                "name": f"byte-{kind}-to-{safe}-{eid[:6]}{EXT}"}

    # ---------- unpack ----------
    def unpack(self, data, remote=False):
        """A BYTE file -> what happened. `remote`: handed over by another node (store and forward): only files for me."""
        n = self.node
        raw = decode(data) if isinstance(data, str) else bytes(data)
        kind, tag = parse_head(raw)
        eid = envelope_id(raw)
        with self.lock:
            if eid in self.d["seen"]:
                return {"kind": kind, "id": eid, "duplicate": True, "from": None, "result": {"state": "duplicate"},
                        "line": "This BYTE file was opened here before: nothing changed"}
        if tag != sneakernet.folder_of(n.sealer.pub):
            if remote:
                raise OfflineError("This BYTE file is not for this device")
            return self._carry(raw, kind, tag, eid)
        kind, sender, body = open_envelope(n.sealer, raw)
        card = body.get("card")
        if not (address.card_valid(card) and card.get("id") == sender):
            raise OfflineError("This BYTE file was changed or damaged: the sender's card does not match")
        account = body.get("account") if isinstance(body.get("account"), str) else None
        sname = str(body.get("name") or sender[:8])[:40]
        if sender != n.signing_key.id:
            n.directory.add(card)
        who = self._nick(account, sname)
        if kind == "message":
            if not n.may_talk(sender):
                raise OfflineError(f"Message from {who} not added: chat only with contacts, add them first")
            text = str(body.get("text", ""))[:2000]
            mid = str(body.get("mid") or eid)[:16]
            with n.lock:
                n.chat.append({"seq": os.urandom(4).hex(), "mid": mid, "time": time.strftime("%H:%M:%S"), "direction": "in",
                               "peer": sname, "peer_id": sender, "text": text, "state": "received from a BYTE file",
                               "file": eid, "written": body.get("t")})
            n._save_chat()
            n.shares.on_chat(text, sname, sender)
            n.event("chat", f"Message from {sname} received from a BYTE file (end-to-end encrypted)")
            result = {"state": "added", "text": text}
            line = f"Message from {who} added to your chat"
        else:
            q = body.get("receipt") if isinstance(body.get("receipt"), dict) else None
            if not q or not n.ledger:
                raise OfflineError("This BYTE file was changed or damaged: no payment in it")
            if q.get("to") != n.account.id:
                raise OfflineError("This payment is for another wallet")
            if q.get("from") in n._blocked_accounts():
                raise OfflineError("Payment from a device you blocked: not taken")
            a = {"receipt": q, "gift": body.get("gift") is True, **({"context": body["context"]} if isinstance(body.get("context"), list) else {}),
                 **({"cert": body["cert"]} if isinstance(body.get("cert"), dict) else {})}
            try:
                h = n._accept_payment(a)
            except (ValueError, balance.Rejected) as e:
                raise OfflineError(f"Payment not taken: {e}") from None
            amount = int(q.get("amount", 0))
            rid = balance.receipt_id(q)
            if h.get("accepted"):
                state = balance.SECURE
                line = f"Payment of {units.fmt(amount)} BYTE received from {who} · it is secure"
            elif h.get("state") == balance.OFFLINE:
                state = balance.OFFLINE
                line = f"Payment of {units.fmt(amount)} BYTE received from {who} · it becomes final when you are online"
            else:
                raise OfflineError(f"Payment not taken: {h.get('text') or h.get('reason')}")
            result = {"state": state, "amount": amount, "amount_text": units.fmt(amount), "rid": rid}
        with self.lock:
            self._remember(sender, card["x"], account, sname)
            self.d["seen"][eid] = int(time.time())
            if len(self.d["seen"]) > SEEN_MAX:
                self.d["seen"] = dict(sorted(self.d["seen"].items(), key=lambda x: x[1])[-SEEN_MAX * 4 // 5:])
            self._save()
        return {"kind": kind, "id": eid, "from": who, "from_id": sender, "result": result, "line": line}

    # ---------- carry for others (store and forward) ----------
    def _carry(self, raw, kind, tag, eid):
        os.makedirs(self.carry_dir, exist_ok=True)
        f = os.path.join(self.carry_dir, f"{tag}-{eid}{EXT}")
        if not os.path.exists(f):
            with open(f + ".tmp", "wb") as h:
                h.write(raw)
            os.replace(f + ".tmp", f)
            self._trim()
            self.node.event("offline", f"BYTE file for another device kept ({len(raw)} B): passed on when it is in reach")
        threading.Thread(target=self.forward, daemon=True).start()
        return {"kind": kind, "id": eid, "from": None, "carried": True, "result": {"state": "carried"},
                "line": "This BYTE file is for another device: it is kept and passed on when that device is in reach"}

    def carried(self):
        out = []
        if os.path.isdir(self.carry_dir):
            for name in os.listdir(self.carry_dir):
                m = re.fullmatch(r"([0-9a-f]{16})-([0-9a-f]{32})\.byte", name)
                if m:
                    f = os.path.join(self.carry_dir, name)
                    out.append((os.path.getmtime(f), os.path.getsize(f), m.group(1), m.group(2), f))
        return sorted(out)

    def _trim(self):
        files, t = self.carried(), time.time()
        total = sum(x[1] for x in files)
        for x in list(files):
            if t - x[0] > CARRY_DAYS * 86400 or len(files) > CARRY_FILES or total > CARRY_BYTES:
                try:
                    os.remove(x[4])
                except OSError:
                    pass
                files.remove(x)
                total -= x[1]

    def _target(self, tag):
        for nid, a in list(self.node.topo.items()):
            x = a.get("x") if isinstance(a, dict) else None
            if nid != self.node.signing_key.id and isinstance(x, str) and len(x) == 64:
                try:
                    if sneakernet.folder_of(x) == tag:
                        return nid
                except ValueError:
                    continue
        return None

    def forward(self):
        """Every carried file whose device is in reach goes there over the normal send path. -> number handed over."""
        n, done = self.node, 0
        if not self.fwd_lock.acquire(blocking=False):
            return 0
        try:
            self._trim()
            for _, _, tag, eid, f in self.carried():
                to = self._target(tag)
                if not to:
                    continue
                r = n.routes_for("send", {"type": "payment", "node": to}, 4000)
                w = r.get("chosen") or min((c for c in r.get("list", []) if c.get("hops")),
                                           key=lambda c: len(c["hops"]), default=None)
                if not w:
                    continue
                try:
                    with open(f, "rb") as h:
                        raw = h.read()
                    header, _, _ = n.request(w["hops"], 0, {"kind": KIND, "data": base64.b64encode(raw).decode()}, 2000,
                                             time_limit=30, hide_sender=len(w["hops"]) > 1)
                except Exception as e:   # noqa: BLE001 - tried again later
                    n.event("offline", f"BYTE file not handed on yet: {str(e)[:120]}")
                    continue
                if header.get("ok") is False:
                    n.event("offline", f"BYTE file refused by {n.name_of(to)}: {str(header.get('text'))[:120]}")
                    continue
                try:
                    os.remove(f)
                except OSError:
                    pass
                with self.lock:
                    self.d["seen"][eid] = int(time.time())
                    self._save()
                done += 1
                n.event("offline", f"BYTE file handed on to {n.name_of(to)}")
        finally:
            self.fwd_lock.release()
        return done

    def take_remote(self, a):
        """Request kind KIND: a carrier hands me a file for me."""
        r = self.unpack(a.get("data"), remote=True)
        return {"delivered": True, "kind": r["kind"], "line": r["line"]}

    def state(self):
        return {"carrying": len(self.carried()), "seen": len(self.d["seen"]), "known": len(self.d["peers"])}

    def start(self):
        """Background: carried files go on when their device is in reach (real node process only)."""
        if self._running:
            return
        self._running = True

        def loop():
            while self.node.running:
                try:
                    if self.carried():
                        self.forward()
                except Exception as e:   # noqa: BLE001 - never stops the node
                    self.node.event("offline", f"BYTE files: {e}")
                time.sleep(FORWARD_EVERY)
        threading.Thread(target=loop, daemon=True).start()
