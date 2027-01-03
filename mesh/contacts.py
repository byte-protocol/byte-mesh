"""Contacts with friend requests: only confirmed contacts may call or chat with this device (docs/CONTACTS.md).

States per device id: pending_out (I asked), pending_in (I was asked), accepted (both said yes), blocked.
A request travels over the free control channel to a neighbour (a device found nearby, or the inviting device a QR code
dialled): contact_req, contact_accept, contact_decline, contact_remove. Every message is signed with the node key
(context "BYTE-contact|"), names sender and receiver and is at most 5 minutes old, so it cannot be replayed elsewhere.
Nobody types an id: the id comes from the link (nearby), from the QR text or from the short code typed on a neighbour.
Own devices (mesh/owndevices.py) always count as accepted contacts.

Spam guard: requests of blocked devices are dropped silently; at most 5 requests per sender and 10 in total per hour.
Friend request fee (owner 14.12.2026 18:50, price 15.12.2026 19:24): only contacts may write, call or send files and BYTE; a
stranger can only send a friend request, and it costs: the request carries a receipt of `fee` units to the receiver (the
receiver's own price, chosen freely without an upper limit, default DEFAULT_FEE = 10 MB, presets 1 MB / 10 MB / 100 MB /
1 GB in the app, 0 = free), bound to the request's nonce. The fee stays with the receiver, also when it declines (spam guard, and
new people get their first BYTE). A declined sender stays «declined» like a blocked one: its next requests are dropped.
Invitations (QR, short code, link) the receiver handed out stay free.
Delivery (owner 15.12.2026 01:24: the app never says «sent» when it did not arrive): an outgoing request keeps its signed
content (`wait`: nonce, proof, fee) until the other side confirms it: contact_got (it arrived, waiting for the answer),
contact_accept or contact_decline. Until then the node tries again by itself (every 5 s, after two minutes every 30 s,
after an hour every 5 minutes, at most a week) with the same nonce, so the fee is never paid twice and the receiver
counts it once. `send` = what the app shows: underway (with the reason: no route, too few relays, ...), delivered,
failed (with the reason). Once confirmed, the signed content stays as `sent`: «Try again» on a delivered request that got no
answer (the yes got lost on the way back, task 6246) and a new request to the same device send that same request again (same
nonce, same fee receipt), so a fee paid in this network is never paid twice. A fee the receiver refuses (e.g. a receipt from
another network) comes back as contact_decline reason «fee_refused» with the reason: the request shows «failed» with it.
Answers (contact_accept / contact_decline) go through the same kind of outbox (`answer`): one that found no way stays
«underway» with the reason and is tried again with the same backoff until it went out (task 6246).
This is the address-free contact list of the call/chat gate; the older address book (address.Contacts, /api/contact)
stays as it is.
"""
import json
import os
import threading
import time

from . import units
from .crypto import canonical, sha, verify

ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"     # no 0/O, 1/I (as for own devices)
INVITE_TTL = 600
LINK_TTL = 7 * 86400       # an invitation link (byte://add/..., shared over WhatsApp, SMS, mail) lives a week, kept on disk
LINK_PREFIX = "byte://add/"
MSG_MAX_AGE = 300
PER_SENDER_HOUR = 5
TOTAL_HOUR = 10
PIC_MAX = 64 * 1024        # own picture: data-URL, at most 64 kB
NAME_MAX = 40
STATES = ("pending_out", "pending_in", "accepted", "blocked", "declined")
# Fee in ledger units (mesh/units.py, 14.12. task 9914; the unit of the network since task 44bc); a profile saved before that held BYTE (`fee`),
# since then `fee_u` holds units and an old `fee` is read once as BYTE x 100.
# owner 15.12. 19:24: «10 Byte ist ja nichts, der Preis muss irgendwann weh tun»: each receiver picks its own price, no upper
# limit; the default is 10 MB (10,000,000 BYTE) = what a device earns relaying 10 MB for others at 1:1 (a few photos):
# easy to earn once for a real friend, 10 GB of relaying for a thousand spam requests.


@units.on_change
def _rescale():
    """The fee constants follow the unit of the network (units.apply, task 44bc)."""
    global MB, DEFAULT_FEE, PRESETS
    MB = 1_000_000 * units.UNITS_PER_BYTE
    DEFAULT_FEE = 10 * MB
    PRESETS = (MB, 10 * MB, 100 * MB, 1000 * MB)   # the app's chips: 1 MB / 10 MB / 100 MB / 1 GB, plus a free field


FEE_REF = "contact:"
RETRY = ((120, 5), (3600, 30), (None, 300))   # (until seconds after the first try, every n seconds)
OUT_GIVE_UP = 7 * 86400    # an outgoing request that found no way for a week counts as failed


def fee_reference(nonce):
    """The reference of a request fee: binds the receipt to this one request (no second request with the same receipt)."""
    return FEE_REF + str(nonce)[:40]


def clean_fee(v):
    """Units: 0 = free, else at least the smallest receipt (1.00 BYTE); no upper limit (owner 15.12. 19:24).
    A whole number of units, also as a string of digits (the app sends large prices as text)."""
    if isinstance(v, bool) or isinstance(v, float) and v != int(v):
        raise ValueError("The price is a whole number")
    v = int(str(v).strip()) if isinstance(v, str) else int(v)
    if v < 0:
        raise ValueError("The price is Free or more")
    if 0 < v < units.MIN_RECEIPT:
        raise ValueError(f"The price is Free or at least {units.fmt(units.MIN_RECEIPT)} BYTE")
    return v


def invite_proof(secret, nonce, device):
    return sha(b"BYTE-contact-invite", secret.encode(), nonce.encode(), device.encode()).hex()


def clean_pic(pic):
    pic = str(pic or "")
    if not pic:
        return ""
    if not pic.startswith("data:image/") or len(pic) > PIC_MAX:
        raise ValueError("Picture: an image of at most 64 kB")
    return pic


def sign_msg(key, body):
    body = dict(body, t=int(time.time()))
    return dict(body, sig=key.sign(b"BYTE-contact|" + canonical(body)))


def check_msg(header, from_id, me):
    """The signed body of a contact message, or None (wrong signature, other receiver, too old)."""
    try:
        body = {k: v for k, v in header.items() if k != "sig"}
        if body.get("from") != from_id or body.get("to") != me:
            return None
        if abs(time.time() - int(body.get("t", 0))) > MSG_MAX_AGE:
            return None
        return body if verify(from_id, b"BYTE-contact|" + canonical(body), header["sig"]) else None
    except (KeyError, TypeError, ValueError):
        return None


def is_device_id(dev):
    """A device id: 64 lower-case hex digits (the signing key)."""
    return isinstance(dev, str) and len(dev) == 64 and all(ch in "0123456789abcdef" for ch in dev)


class ContactBook:
    def __init__(self, path, default_name):
        self.path, self.default_name = path, default_name
        self.lock = threading.RLock()
        self.items = {}            # id -> {"state", "name", "pic", "t", "code"?}
        self.profile = {"name": "", "pic": ""}   # fee: `fee_u` (units) or an old `fee` (BYTE) from before 0.35, see fee()
        self.invites = {}          # secret -> {"t", "qr"}
        self.recent = []           # (time, sender) of incoming requests, for the hourly limits
        self.fees = []             # receipt ids of request fees taken: one request per fee
        self.removed = {}          # id -> when it was removed here (own devices take the removal over, not the old entry)
        self.on_change = None      # called after a change of an entry: the node hands it to my other own devices
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    d = json.load(f)
                # a request of mine to a cut id (not 64 hex) can never be delivered: dropped (task c716)
                self.items = {k: v for k, v in d.get("contacts", {}).items() if v.get("state") in STATES
                              and (v.get("state") != "pending_out" or is_device_id(k))}
                self.profile.update(d.get("profile", {}))
                self.invites = {k: v for k, v in (d.get("links") or {}).items() if time.time() - v.get("t", 0) <= LINK_TTL}
                self.fees = [x for x in d.get("fees", []) if isinstance(x, str)][-2000:]
                self.removed = {k: int(v) for k, v in (d.get("removed") or {}).items() if isinstance(v, (int, float))}
            except (OSError, ValueError):
                pass

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"contacts": self.items, "profile": self.profile,
                       "links": {k: v for k, v in self.invites.items() if v.get("link")}, "fees": self.fees[-2000:],
                       "removed": self.removed}, f)
        os.replace(tmp, self.path)
        if self.on_change:
            try:
                self.on_change()
            except Exception:   # noqa: BLE001   # telling the other devices never stops the book
                pass

    # ---------- own profile ----------
    def my_profile(self):
        return {"name": self.profile.get("name") or self.default_name(), "pic": self.profile.get("pic") or ""}

    def fee(self):
        """My price for a friend request from a stranger, in units (0 = free; units.UNITS_PER_BYTE per BYTE)."""
        try:
            if "fee_u" in self.profile:
                return clean_fee(self.profile["fee_u"])
            if "fee" in self.profile:          # saved before 14.12. (BYTE): read once as units
                return clean_fee(int(self.profile["fee"]) * units.UNITS_PER_BYTE)
            return DEFAULT_FEE
        except (TypeError, ValueError):
            return DEFAULT_FEE

    def set_profile(self, name=None, pic=None, fee=None):
        with self.lock:
            if fee is not None:
                self.profile["fee_u"] = clean_fee(fee)
                self.profile.pop("fee", None)
            if name is not None:
                name = str(name).strip()[:NAME_MAX]
                if not name:
                    raise ValueError("The name is empty")
                self.profile["name"] = name
            if pic is not None:
                self.profile["pic"] = clean_pic(pic)
            self._save()
        return self.my_profile()

    # ---------- states ----------
    def state(self, dev):
        return (self.items.get(dev) or {}).get("state")

    def is_accepted(self, dev):
        return self.state(dev) == "accepted"

    def is_blocked(self, dev):
        return self.state(dev) == "blocked"

    def is_declined(self, dev):
        """I declined this device's request: its next requests are dropped like a blocked one's."""
        e = self.items.get(dev) or {}
        return e.get("state") == "declined" and e.get("by") == "me"

    def _set(self, dev, state, name=None, pic=None, **kw):
        e = self.items.get(dev) or {"name": "", "pic": ""}
        e.update(state=state, t=int(time.time()), **kw)
        if name:
            e["name"] = str(name)[:NAME_MAX]
        if pic is not None:
            try:
                e["pic"] = clean_pic(pic)
            except ValueError:
                pass
        self.items[dev] = e
        self._save()
        return e

    def waiting(self):
        """Requests from an invitation link that wait until the inviting device is in reach: {id: {"nonce", "proof"}}."""
        with self.lock:
            return {k: dict(v["wait"]) for k, v in self.items.items() if v.get("state") == "pending_out" and v.get("wait")}

    def asked(self, dev, name):
        with self.lock:
            if self.is_blocked(dev):
                raise ValueError("This device is blocked, unblock it first")
            if self.state(dev) == "declined":
                raise ValueError("You declined this device before: allow it again first" if self.is_declined(dev)
                                 else "This person declined your friend request")
            if self.is_accepted(dev):
                return "accepted"
            if self.state(dev) == "pending_in":      # both asked each other: that is a yes on both sides
                self._set(dev, "accepted", name)
                return "accepted"
            self._set(dev, "pending_out", name)
            return "pending_out"

    def allow_request(self, dev, nonce=None):
        """Hourly limits of incoming requests (spam guard); blocked senders never get through. The same request again
        (same nonce: the sender tries until it hears back) counts once."""
        with self.lock:
            if self.is_blocked(dev) or self.is_declined(dev):
                return False
            now = time.time()
            self.recent = [r for r in self.recent if now - r[0] < 3600]
            if nonce and any(r[1] == dev and r[2] == nonce for r in self.recent):
                return True
            if len(self.recent) >= TOTAL_HOUR or sum(1 for r in self.recent if r[1] == dev) >= PER_SENDER_HOUR:
                return False
            self.recent.append((now, dev, nonce))
            return True

    # ---------- outgoing request: kept until the other side confirms it ----------
    def out_start(self, dev, kw):
        """The signed content of my request (nonce, proof, fee) is kept and tried again until the answer comes."""
        with self.lock:
            e = self.items.get(dev)
            if not e or e.get("state") != "pending_out":
                return False
            e["wait"] = dict(kw)
            e["send"] = {"state": "underway", "t0": time.time(), "tries": 0, "t_try": 0, "note": "Sending"}
            self._save()
            return True

    def out_due(self, dev, now=None):
        """Is a new try of the waiting request due (backoff RETRY)? After OUT_GIVE_UP it counts as failed."""
        now = now or time.time()
        with self.lock:
            e = self.items.get(dev) or {}
            s = e.get("send") or {}
            if e.get("state") != "pending_out" or not e.get("wait"):
                return False
            t0 = s.get("t0") or now
            if now - t0 > OUT_GIVE_UP:
                e.pop("wait", None)
                self.out_set(dev, state="failed", note=f"Not delivered within {OUT_GIVE_UP // 86400} days: "
                             + str(s.get("note") or "no way to this device"))
                return False
            every = next(n for until, n in RETRY if until is None or now - t0 < until)
            return now - (s.get("t_try") or 0) >= every

    def out_set(self, dev, **kw):
        """Updates what the app shows for my request (state, note, privacy, ...)."""
        with self.lock:
            e = self.items.get(dev)
            if not e:
                return None
            s = e.setdefault("send", {"t0": time.time(), "tries": 0})
            s.update(kw)
            if "privacy" in kw and not kw["privacy"]:
                s.pop("privacy", None)
            self._save()
            return dict(s)

    def out_done(self, dev, nonce=None, state="delivered", note="Delivered: waiting for the answer"):
        """The other side confirmed my request (contact_got with its nonce, or its answer): no more tries. The content
        stays as `sent` (sent again as it is by «Try again» / a new request: no second fee)."""
        with self.lock:
            e = self.items.get(dev)
            if not e or e.get("state") != "pending_out":
                return False
            w = e.get("wait") or {}
            if nonce is not None and w and w.get("nonce") != nonce:
                return False      # an answer to an older request
            if not w and state == "delivered" and (e.get("send") or {}).get("state") == "delivered":
                return False      # confirmed already (the answer in the reply and the reply itself)
            if w:
                e["sent"] = dict(w)
            e.pop("wait", None)
            s = e.setdefault("send", {"t0": time.time(), "tries": 0})
            s.update(state=state, note=note, t_done=time.time())
            s.pop("privacy", None)
            self._save()
            return True

    def kept(self, dev):
        """The signed content of my request to `dev` (waiting, or already confirmed: `sent`), or None."""
        with self.lock:
            e = self.items.get(dev) or {}
            if e.get("state") != "pending_out":
                return None
            k = e.get("wait") or e.get("sent")
            return dict(k) if k else None

    def out_again(self, dev):
        """«Try again» on a confirmed request without answer: its kept content goes out once more (same nonce and fee)."""
        with self.lock:
            e = self.items.get(dev) or {}
            if e.get("state") != "pending_out" or e.get("wait") or not e.get("sent"):
                return False
            e["wait"] = dict(e["sent"])
            e.setdefault("send", {"t0": time.time(), "tries": 0}).update(state="underway", note="Sending again", t0=time.time())
            self._save()
            return True

    # ---------- my answers (yes / no): kept until they went out (task 6246) ----------
    def ans_set(self, dev, type_, **kw):
        """My answer to `dev` did not go out (yet): kept with the reason, tried again with the backoff RETRY."""
        with self.lock:
            e = self.items.get(dev)
            if not e:
                return None
            a = e.get("answer") if (e.get("answer") or {}).get("type") == type_ else None
            if a is None:
                a = e["answer"] = {"type": type_, "state": "underway", "t0": time.time(), "tries": 0, "t_try": 0}
            a.update(kw)
            if "privacy" in kw and not kw["privacy"]:
                a.pop("privacy", None)
            self._save()
            return dict(a)

    def ans_done(self, dev):
        with self.lock:
            e = self.items.get(dev)
            if e and e.pop("answer", None) is not None:
                self._save()
                return True
            return False

    def answers_due(self, now=None):
        """Devices whose kept answer is due for a new try; after OUT_GIVE_UP it counts as failed (stays visible)."""
        now = now or time.time()
        out = []
        with self.lock:
            for dev, e in self.items.items():
                a = e.get("answer")
                if not isinstance(a, dict) or a.get("state") != "underway":
                    continue
                t0 = a.get("t0") or now
                if now - t0 > OUT_GIVE_UP:
                    a.update(state="failed", note=f"Not sent within {OUT_GIVE_UP // 86400} days: " + str(a.get("note") or ""))
                    self._save()
                    continue
                every = next(n for until, n in RETRY if until is None or now - t0 < until)
                if now - (a.get("t_try") or 0) >= every:
                    out.append(dev)
        return out

    def request_in(self, dev, name, pic, auto=False, fee=None, account=None):
        """A request arrived (already checked: signature, limits, fee). auto = proof of my QR invitation: my yes was the QR.
        fee = {"amount", "state": "secure"|"offline", "rid"} of the paid fee. Returns the new state."""
        with self.lock:
            st = self.state(dev)
            if st == "blocked" or self.is_declined(dev):
                return None
            kw = dict(**({"fee": fee} if fee else {}), **({"account": account} if account else {}))
            if st in ("accepted", "pending_out") or auto:
                for k in ("wait", "send", "relays", "sent"):
                    (self.items.get(dev) or {}).pop(k, None)
                self._set(dev, "accepted", name, pic, **kw)
                return "accepted"
            self._set(dev, "pending_in", name, pic, **kw)
            return "pending_in"

    def decline(self, dev):
        """I decline a request: the entry stays as «declined» (by me), its next requests are dropped; the fee stays mine."""
        with self.lock:
            if self.state(dev) != "pending_in":
                return False
            self._set(dev, "declined", by="me")
            return True

    def got_decline(self, dev):
        """The other side declined my request: kept as «declined» (by them), no second paid request to it."""
        with self.lock:
            if self.state(dev) != "pending_out":
                return False
            for k in ("wait", "send", "relays", "sent"):
                self.items[dev].pop(k, None)
            self._set(dev, "declined", by="them")
            return True

    def fee_secure(self, rid):
        """The fee of a request became a secure payment (online check): the «offline payment» mark goes."""
        with self.lock:
            for e in self.items.values():
                f = e.get("fee")
                if isinstance(f, dict) and f.get("rid") == rid and f.get("state") != "secure":
                    f["state"] = "secure"
                    self._save()
                    return True
        return False

    def fee_used(self, rid, mark=False):
        """Was this fee receipt taken for a request already? mark=True: remember it now."""
        with self.lock:
            if rid in self.fees:
                return True
            if mark:
                self.fees.append(rid)
                self._save()
            return False

    def offline_fees(self):
        """Receipt ids of request fees that are still offline payments."""
        with self.lock:
            return [e["fee"]["rid"] for e in self.items.values()
                    if isinstance(e.get("fee"), dict) and e["fee"].get("state") == "offline" and e["fee"].get("rid")]

    def accept(self, dev):
        with self.lock:
            if self.state(dev) != "pending_in":
                raise ValueError("No request from this device")
            return self._set(dev, "accepted")

    def got_accept(self, dev, name, pic, account=None):
        with self.lock:
            if self.state(dev) not in ("pending_out", "accepted"):
                return False
            for k in ("wait", "send", "relays", "sent"):
                self.items[dev].pop(k, None)
            self._set(dev, "accepted", name, pic, **({"account": account} if account else {}))
            return True

    def drop(self, dev, only=None):
        """Removes the entry (decline, withdraw, remove). only: just in these states. Returns the old state."""
        with self.lock:
            st = self.state(dev)
            if st and (only is None or st in only):
                del self.items[dev]
                self.removed[dev] = int(time.time())
                self._save()
                return st
            return None

    def block(self, dev, name=None):
        with self.lock:
            return self._set(dev, "blocked", name)

    def unblock(self, dev):
        """Allow again: a blocked device, or one whose request I declined (or that declined mine)."""
        return self.drop(dev, ("blocked", "declined"))

    def update_profile(self, dev, name, pic, account=None):
        with self.lock:
            if self.is_accepted(dev):
                self._set(dev, "accepted", name, pic, **({"account": account} if account else {}))

    # ---------- one identity, several devices (16.12.2026) ----------
    SYNC_STATES = ("accepted", "blocked", "declined")

    def sync_out(self):
        """What my other own devices take over: the settled entries (no request in flight, no fee receipt) and removals."""
        with self.lock:
            return {"items": {k: {x: v[x] for x in ("state", "name", "pic", "t", "account", "by", "idn") if x in v}
                              for k, v in self.items.items() if v.get("state") in self.SYNC_STATES},
                    "removed": dict(self.removed)}

    def sync_in(self, d):
        """Entries from an own device: the newer one wins (t), a removal not older than the entry removes it (times are whole
        seconds: in the same second the removal wins, as it does against an incoming entry above). -> changed?"""
        changed = False
        with self.lock:
            on, self.on_change = self.on_change, None    # taking over is no change to tell back
            try:
                for k, v in ((d or {}).get("items") or {}).items():
                    if not isinstance(v, dict) or v.get("state") not in self.SYNC_STATES or len(str(k)) != 64:
                        continue
                    e = self.items.get(k)
                    t = int(v.get("t") or 0)
                    if (e and int(e.get("t") or 0) >= t) or self.removed.get(k, 0) >= t:
                        continue
                    if e and e.get("state") == "pending_in" and v["state"] == "accepted":
                        pass    # accepted on the other device: here too
                    kw = {x: v[x] for x in ("account", "by", "idn") if isinstance(v.get(x), str)}
                    self._set(k, v["state"], v.get("name"), v.get("pic"), **kw)
                    self.items[k]["t"] = t
                    for x in ("wait", "send", "relays"):
                        self.items[k].pop(x, None)
                    changed = True
                for k, t in ((d or {}).get("removed") or {}).items():
                    e = self.items.get(k)
                    if isinstance(t, (int, float)) and e and int(e.get("t") or 0) <= t and e.get("state") in self.SYNC_STATES:
                        del self.items[k]
                        self.removed[k] = int(t)
                        changed = True
                if changed:
                    self._save()
            finally:
                self.on_change = on
        return changed

    def accounts(self):
        """The wallet accounts of my accepted contacts (told in their signed contact messages)."""
        with self.lock:
            return {v["account"] for v in self.items.values() if v.get("state") == "accepted" and v.get("account")}

    def list(self):
        with self.lock:
            return {k: dict(v) for k, v in self.items.items()}

    # ---------- invitations (QR / short code) ----------
    @staticmethod
    def _ttl(v):
        return LINK_TTL if v.get("link") else INVITE_TTL

    def invite(self, qr, link=False):
        """A fresh secret: QR (single use, 10 min), short code (8 characters, 10 min) or invitation link (single use,
        a week, survives a restart). The link carries only the device id and this secret: no address, no name."""
        n = 32 if qr or link else 8
        secret = "".join(ALPHABET[b % 32] for b in os.urandom(n))
        with self.lock:
            now = time.time()
            for k in [k for k, v in self.invites.items() if now - v["t"] > self._ttl(v)]:
                del self.invites[k]
            self.invites[secret] = {"t": now, "qr": bool(qr or link), **({"link": True} if link else {})}
            if link:
                self._save()
        return secret

    def check_invite(self, nonce, device, proof):
        with self.lock:
            now = time.time()
            for secret, v in list(self.invites.items()):
                if now - v["t"] <= self._ttl(v) and proof == invite_proof(secret, nonce, device):
                    if v["qr"]:
                        self.invites.pop(secret, None)    # a QR and a link are single use
                        if v.get("link"):
                            self._save()
                    return secret, v["qr"]
        return None
