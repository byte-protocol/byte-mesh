"""Own devices: which nodes belong to the same owner (wallet), by signed pairing certificates.

The first device opens the group with its account key (the owner wallet): group id = account id. Every further device is
added by a device that is already a member and consents itself, so each certificate carries two signatures (the adding
member and the new device). No private key ever leaves a device. A member is valid if a chain of certificates leads from
the group's first device to it. Certificates are public data (ids, names, signatures) and are synchronised over the
mesh links between members.

Adding and removing a device (wallet audit 22.12.2026, task eedf): only the device that opened the group (it holds the
wallet key the group is named after) adds or removes another device; every device may leave by itself. Before, any member
could add or remove any other one, so a stolen phone could throw the owner's PC out of its own group, and two revocations against each other were
settled by the order they arrived in (every node saw another group). A device also never certifies itself (`by` must be
another member), and a certificate or revocation dated in the future is not taken over: before, a member could write
itself an unremovable certificate with a time far ahead. Only certificates of the own group are kept. Is the first device gone for good, the others leave and one of them opens a new group.
"""
import hmac
import json
import os
import platform
import threading
import time

from .crypto import canonical, sha, verify
from .keystore import write_private

ASK_TTL = 180
INVITE_TTL = 300
FUTURE_SKEW = 3600       # seconds a certificate or revocation may be dated ahead of this device's clock (clocks differ)
CERTS_MAX = 1000         # certificates kept for the group (members come and go; nobody fills the disk)
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"     # no 0/O, 1/I


def _cert_body(c):
    return {k: c[k] for k in ("group", "device", "name", "os", "by", "t", "root")}


def _check_cert(c):
    try:
        body = _cert_body(c)
        if not verify(c["by"], b"BYTE-own-add|" + canonical(body), c["sig_by"]):
            return False
        if not verify(c["device"], b"BYTE-own-join|" + canonical(body), c["sig_dev"]):
            return False
        if c["root"]:    # group opened under the owner wallet key: the group id is that key
            return c["by"] == c["group"] and verify(c["device"], b"BYTE-own-root|" + canonical(body), c["sig_root"])
        return c["by"] != c["device"]    # nobody adds itself: another member vouches
    except (KeyError, TypeError, ValueError):
        return False


def _in_time(x, now):
    t = x.get("t") if isinstance(x, dict) else None
    return isinstance(t, int) and not isinstance(t, bool) and 0 < t <= now + FUTURE_SKEW


def _check_revoke(r):
    try:
        body = {k: r[k] for k in ("group", "device", "by", "t")}
        return verify(r["by"], b"BYTE-own-revoke|" + canonical(body), r["sig"])
    except (KeyError, TypeError, ValueError):
        return False


def _chain(certs, group):
    """{device: certificate} of every device a chain of certificates leads to from the group's first device (before
    revocations). The newest certificate of a device counts: a device that was removed and added again later
    (certificate newer than the revocation) belongs again; before, the oldest certificate was kept and the old
    revocation removed the device for ever (task a4bd, 20.12.2026)."""
    valid = {c["device"]: c for c in certs if c["group"] == group and c["root"] and _check_cert(c)}
    roots = set(valid)
    for c in certs:
        # only the first device adds: a certificate signed by any other member does not count (a stolen member device
        # could otherwise add the thief's devices, which add the stolen one again after its removal, without end)
        if c["group"] != group or c["root"] or c["by"] not in roots or not _check_cert(c):
            continue
        cur = valid.get(c["device"])
        if cur is None or c["t"] > cur["t"]:
            valid[c["device"]] = c
    return valid


def _members_of(certs, revokes, group):
    """{device: certificate} of the members of `group` after the revocations. A revocation counts only if it is newer
    than the certificate it removes, and only from the device that opened the group (the wallet) or from the removed
    device itself (it leaves); the order of arrival does not matter (sorted by time, and nobody but the first device
    removes others)."""
    valid = _chain(certs, group)
    roots = {c["device"] for c in valid.values() if c["root"]}
    for r in sorted(revokes, key=lambda r: r.get("t", 0)):
        if r["group"] != group or r["device"] not in valid or not _check_revoke(r):
            continue
        if not (r["by"] in roots or r["by"] == r["device"]):
            continue
        if r["t"] >= valid[r["device"]]["t"]:
            del valid[r["device"]]
    return valid


def short_code(a, b, nonce):
    """Four digits both screens show, so the owner sees that both devices talk about the same pairing."""
    d = sha(b"BYTE-own-code", *sorted([a.encode(), b.encode()]), nonce.encode())
    return f"{int.from_bytes(d[:4], 'big') % 10000:04d}"


def invite_proof(secret, nonce, device):
    return sha(b"BYTE-own-invite", secret.encode(), nonce.encode(), device.encode()).hex()


def wallet_of(certs):
    """Third-party check: the wallet address (group id) all these certificates lead to, or None. The group's first
    certificate must be signed by exactly that wallet key; a made-up group id fails here."""
    roots = [c for c in certs if c.get("root") and _check_cert(c)]
    return roots[0]["group"] if roots else None


class OwnDevices:
    def __init__(self, path, node_key, account_key, name_fn):
        self.path, self.node, self.account, self.name_fn = path, node_key, account_key, name_fn
        self.lock = threading.RLock()
        self.certs, self.revokes = [], []
        self.incoming = {}     # device id -> {"name", "os", "nonce", "t"}   asked to join me
        self.outgoing = {}     # device id -> {"nonce", "t"}                 I asked to join it
        self.invites = {}      # secret -> {"t", "qr"}                       invitations I handed out (single use)
        self._members = (None, {})   # (certs/revokes they were checked from, result): members() is asked by every offer
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                d = json.load(f)
            self.certs, self.revokes = d.get("certs", []), d.get("revokes", [])

    def _save(self):
        write_private(self.path, json.dumps({"certs": self.certs, "revokes": self.revokes}))   # owner-readable only (task dc24)

    # ---------- membership ----------
    def members(self):
        """{device id: certificate} of all valid, not revoked members of the group this device is in."""
        with self.lock:
            # certificates and revocations are only ever added: the same lists give the same members. Checking every
            # signature again on each call (offers, hub, status: many times a second) cost seconds on a phone (task cab7)
            key = (id(self.certs), len(self.certs), id(self.revokes), len(self.revokes))
            if self._members[0] == key:
                return dict(self._members[1])
            valid = self._check_members()
            self._members = (key, valid)
            return dict(valid)

    def _check_members(self):
        with self.lock:
            # the groups this device holds a certificate of, newest first: a device that left one group (or was removed)
            # belongs to the one it joined or opened afterwards; before, the oldest certificate decided and a device that
            # left could never open a new group (verifier of the wallet audit, 22.12.2026)
            groups = []
            for c in sorted((c for c in self.certs if c["device"] == self.node.id), key=lambda c: -c.get("t", 0)):
                if c["group"] not in groups:
                    groups.append(c["group"])
            for group in groups:
                valid = _members_of(self.certs, self.revokes, group)
                if self.node.id in valid:
                    return valid
            return {}

    def group(self):
        m = self.members()
        return next(iter(m.values()))["group"] if m else None

    # ---------- creating certificates ----------
    def _new_cert(self, device, name, os_name, root):
        body = {"group": self.account.id if root else self.group(), "device": device, "name": name, "os": os_name,
                "by": self.account.id if root else self.node.id, "t": int(time.time()), "root": root}
        return dict(body, sig_by=(self.account if root else self.node).sign(b"BYTE-own-add|" + canonical(body)))

    def _open_group(self):
        """First pairing: this device opens the group under the owner wallet key."""
        c = self._new_cert(self.node.id, self.name_fn(), platform.system().lower(), True)
        body = _cert_body(c)
        c["sig_root"] = self.node.sign(b"BYTE-own-root|" + canonical(body))
        c["sig_dev"] = self.node.sign(b"BYTE-own-join|" + canonical(body))
        self.merge([c], [])

    # ---------- merging ----------
    def merge(self, certs, revokes):
        """Takes over verified certificates and revocations. Returns True if something new arrived.

        Kept is only what belongs to the own group (or, while this device has none yet, to the group a certificate for
        this device names) and what a member of that group signed: a stranger's signatures, however valid, fill nothing
        here. Dated in the future (beyond FUTURE_SKEW) is refused."""
        now = time.time()
        new = False
        with self.lock:
            certs = [c for c in (certs or [])[:200] if isinstance(c, dict) and _in_time(c, now) and _check_cert(c)]
            revokes = [r for r in (revokes or [])[:200] if isinstance(r, dict) and _in_time(r, now) and _check_revoke(r)]
            group = self.group()
            if not group:   # not in a group yet: the group of a certificate made for this device
                mine = [c for c in certs if c["device"] == self.node.id]
                group = mine[0]["group"] if mine else None
            if not group:
                return False
            have = {(c["device"], c["t"], c["by"]) for c in self.certs}
            cand = [c for c in certs if c["group"] == group and (c["device"], c["t"], c["by"]) not in have]
            # only certificates of the chain count: issued by a member (as seen with the new ones included)
            roots = {c["device"] for c in _chain(self.certs + cand, group).values() if c["root"]}
            for c in cand:
                if len(self.certs) >= CERTS_MAX:
                    break
                if (c["root"] and c["by"] == group) or c["by"] in roots:
                    self.certs.append(c)
                    new = True
            valid = _chain(self.certs, group)
            roots = {c["device"] for c in valid.values() if c["root"]}
            hr = {(r["device"], r["t"], r["by"]) for r in self.revokes}
            for r in revokes:
                # only what counts is kept: by the first device or by the removed device itself. A stolen member could
                # otherwise fill the list with its own revocations until the first device's real one no longer fitted
                # into a sync message (verifier of the wallet audit, 22.12.2026)
                if (r["group"] == group and (r["device"], r["t"], r["by"]) not in hr and r["device"] in valid
                        and (r["by"] in roots or r["by"] == r["device"])):
                    self.revokes.append(r)
                    hr.add((r["device"], r["t"], r["by"]))
                    new = True
            if new:
                self._prune()
                self._members = (None, {})
                self._save()
        return new

    def _prune(self):
        """Membership depends on the newest certificate and the newest revocation of a device only: the rest is dropped,
        so the book holds at most two entries per device and group, whatever arrives."""
        newest = {}
        for c in self.certs:
            k = (c["group"], c["device"])
            if k not in newest or c["t"] > newest[k]["t"]:
                newest[k] = c
        self.certs = sorted(newest.values(), key=lambda c: (c["group"], c["t"]))
        newest = {}
        for r in self.revokes:
            k = (r["group"], r["device"])
            if k not in newest or r["t"] > newest[k]["t"]:
                newest[k] = r
        self.revokes = sorted(newest.values(), key=lambda r: (r["group"], r["t"]))

    def snapshot(self):
        with self.lock:
            group = self.group()
            if not group:
                return [], []
            return [c for c in self.certs if c["group"] == group], [r for r in self.revokes if r["group"] == group]

    # ---------- pairing steps ----------
    def ask(self, to_id, nonce):
        with self.lock:
            self.outgoing[to_id] = {"nonce": nonce, "t": time.time()}

    def asked_by(self, dev, name, os_name, nonce):
        with self.lock:
            self.incoming[dev] = {"name": name, "os": os_name, "nonce": nonce, "t": time.time()}

    def pending(self):
        now = time.time()
        with self.lock:
            for d in (self.incoming, self.outgoing):
                for k in [k for k, v in d.items() if now - v["t"] > ASK_TTL]:
                    del d[k]
            return ([{"id": k, "name": v["name"], "code": short_code(self.node.id, k, v["nonce"])} for k, v in self.incoming.items()],
                    [{"id": k, "code": short_code(self.node.id, k, v["nonce"])} for k, v in self.outgoing.items()])

    def grant(self, dev):
        """The owner confirmed a request on this device: certificate with my signature (plus my chain) for the other device
        to counter-sign."""
        with self.lock:
            if dev not in self.incoming:
                raise ValueError("The request has expired, ask again")
            if self.group() and not self.is_root():
                who = self.root_name() or "the first device"
                raise ValueError(f"Only the device that opened this group adds devices: {who}")
            req = self.incoming.pop(dev)
            if not self.group():
                self._open_group()
            return self._new_cert(dev, req["name"], req["os"], False), *self.snapshot()

    def accept_grant(self, cert, certs, revokes, from_id):
        """I asked for this and the owner confirmed on the other device: take its chain, counter-sign (my own consent)."""
        with self.lock:
            if from_id not in self.outgoing:
                raise ValueError("Nobody was asked")
            if cert.get("device") != self.node.id or cert.get("by") != from_id or cert.get("root"):
                raise ValueError("Certificate is not for this device")
            if not verify(cert["by"], b"BYTE-own-add|" + canonical(_cert_body(cert)), cert["sig_by"]):
                raise ValueError("Signature wrong")
            cert = dict(cert, sig_dev=self.node.sign(b"BYTE-own-join|" + canonical(_cert_body(cert))))
            del self.outgoing[from_id]
            self.merge(certs + [cert], revokes)
            if self.node.id not in self.members():
                # nothing silent: before, the other device announced the new member while this one showed no group
                ahead = cert.get("t", 0) - time.time()
                raise ValueError("The certificate is dated %d min ahead of this device's clock: set the time on both devices and ask again"
                                 % (ahead / 60) if ahead > FUTURE_SKEW else "The other device's chain of certificates does not lead to this device")
            return cert

    def decline(self, dev):
        with self.lock:
            self.incoming.pop(dev, None)
            self.outgoing.pop(dev, None)

    def is_root(self):
        """Is this the device that opened the group (it holds the wallet key the group is named after)?"""
        m = self.members()
        return bool(m.get(self.node.id, {}).get("root"))

    def root_name(self):
        m = self.members()
        return next((c["name"] for c in m.values() if c.get("root")), None)

    def revoke(self, dev):
        """Removes another device: only from the first device of the group (see the module text). Raises ValueError."""
        with self.lock:
            if dev not in self.members() or dev == self.node.id:
                raise ValueError("Not another member")
            if not self.is_root():
                who = self.root_name() or "the first device"
                raise ValueError(f"Only the device that opened this group removes devices: {who}. "
                                 f"Any device can leave the group by itself.")
            self._revoke(dev)

    def leave(self):
        """This device leaves the group by itself (also the way out when the first device is gone). Raises ValueError."""
        with self.lock:
            if self.node.id not in self.members():
                raise ValueError("This device is in no group")
            if self.is_root():
                raise ValueError("The first device of a group does not leave it: remove the other devices instead")
            self._revoke(self.node.id)

    def _revoke(self, dev):
        body = {"group": self.group(), "device": dev, "by": self.node.id, "t": int(time.time())}
        self.merge([], [dict(body, sig=self.node.sign(b"BYTE-own-revoke|" + canonical(body)))])

    # ---------- invitations (QR / short code) ----------
    def invite(self, qr):
        """New single-use invitation. qr=True: long secret (QR text, 128 bit, joins without a click on this device);
        qr=False: short code of 8 characters, the owner still confirms here (a short code alone is guessable)."""
        n = 32 if qr else 8
        secret = "".join(ALPHABET[b % 32] for b in os.urandom(n))
        with self.lock:
            now = time.time()
            for k in [k for k, v in self.invites.items() if now - v["t"] > INVITE_TTL]:
                del self.invites[k]
            self.invites[secret] = {"t": now, "qr": qr}
        return secret

    def check_invite(self, nonce, device, proof):
        """Secret of the invitation this proof belongs to (and whether it was a QR), or None."""
        with self.lock:
            now = time.time()
            for secret, v in list(self.invites.items()):
                if now - v["t"] <= INVITE_TTL and hmac.compare_digest(str(proof), invite_proof(secret, nonce, device)):
                    return secret, v["qr"]
        return None

    def use_invite(self, secret):
        with self.lock:
            self.invites.pop(secret, None)
