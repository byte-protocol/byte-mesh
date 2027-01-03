"""One identity for all own devices (owner 16.12.2026): the short address `three-words.id.byte` and the identity's devices.

Identity = the key of the own-devices group (mesh/owndevices.py: the first device opened it with its account key), or the
account key of a device that is not paired with anything. Every own device is «this device of that identity».

1. Short address. The three words of the identity key with the derivation of mesh/address.py (BYTE-address-v1, the same
   7776 words): `lime-river-fox.id.byte`, free, nothing to buy. `id` is reserved (names.RESERVED), so no bought name can
   ever look like it. Two identities with the same three words: first claim wins (the older card; a card is never older
   than when this node first saw it, minus WINDOW, as for names), the other one stays reachable with its four check
   characters: `lime-river-fox-7r4z.id.byte`.
2. Identity card `{v, idn, by, t, t0, entries, certs, revokes, sig}`: signed by the identity key itself (`by` = idn) or by
   a member device, then `certs`/`revokes` prove that `by` belongs to the group `idn`. `entries` are the path mounts of
   the short address, the same form as a bought name (names.mount_ok: "" = the main site, "<folder>", "app/<prog>",
   "live/<channel>"). The newest card (t) of an identity wins; own devices start from the newest card they know, so they
   never undo each other. A card is published only once something is shown at the address (a site, a program or a live
   channel): a phone used only for chat never appears in public (docs IDENTITY-AND-NAMES.md §5). Gossip: on connect and
   on change to every neighbour, a query with TTL to the neighbours when an address is unknown, kept on disk (offline).
3. Peers: what this node learned about OTHER identities from contact and chat messages (their signed own-devices
   certificates): which devices belong to which identity. Chat and contacts use it: a contact accepted on one device is a
   contact of every device of that identity (node.may_talk), a message goes to whichever of them is in reach.
"""
import json
import os
import re
import threading
import time

from . import address, names, owndevices
from .crypto import canonical, verify

SUFFIX = ".id." + names.TLD
WINDOW = names.WINDOW            # a card older than this on arrival counts from its arrival (no back-dating)
MAX_CARDS = 5000                 # cards kept (flood guard, the farthest addresses go first like address.Directory)
PER_ADDRESS = 4                  # cards per three words (flood guard, as address.Directory)
MAX_CERTS = 32
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def words(idn) -> str:
    """'lime-river-fox' of an identity key."""
    return "-".join(address.WORDS[i] for i in address.derive(idn))


def short(idn, full=False) -> str:
    """The short address: 'lime-river-fox.id.byte' (full: with the check characters, for a mix-up)."""
    w = words(idn)
    return (w + "-" + address.check_chars(idn).lower() if full else w) + SUFFIX


def parse(text):
    """'lime-river-fox.id.byte/live/gps' -> ('lime-river-fox', '7r4z' or '', ['live', 'gps']) or None."""
    host, segs = names.split(text)
    host = host.lower().rstrip(".")
    if not host.endswith(SUFFIX):
        return None
    lab = host[:-len(SUFFIX)].split("-")
    check = ""
    if len(lab) == 4 and len(lab[3]) == 4 and all(c.upper() in address.CHECK_ALPHABET for c in lab[3]):
        check = lab.pop()
    if len(lab) != 3 or not all(w in address.INDEX for w in lab):
        return None
    return "-".join(lab), check, segs


_CERT_KEYS = ("group", "device", "name", "os", "by", "t", "root")
_REVOKE_KEYS = ("group", "device", "by", "t")


def _well_formed(x, keys, group):
    return isinstance(x, dict) and x.get("group") == group and all(k in x for k in keys) and isinstance(x.get("t"), int)


def members_of(certs, revokes, group):
    """{device: cert} of the group, for any group (a contact's identity): THE SAME rule as the devices themselves use
    (owndevices._members_of, wallet audit 22.12.2026): only the device that opened the group adds (a certificate signed
    by any other member counts nothing), a revocation counts from the first device or from the removed device itself.
    Until 0.116 this third-party check still used the old rule «any member adds, any member revokes»: a stolen, already
    removed phone could certify the thief's device, and everybody else (chat, the first checkpoint of a fresh node, the
    identity card) took it for the owner's (API audit 25.12.2026, task dc24)."""
    # security audit 6373 (26.12.2026): the cut came BEFORE the signature check, so 32 junk entries pushed the real
    # ones (a founder's revocation of a stolen phone) out of sight for good; now only entries whose signatures verify
    # are counted and cut (bounded input: at most 8 x MAX_CERTS are even looked at)
    certs = [c for c in (certs or [])[:MAX_CERTS * 8] if _well_formed(c, _CERT_KEYS, group) and owndevices._check_cert(c)][:MAX_CERTS]
    revokes = [r for r in (revokes or [])[:MAX_CERTS * 8] if _well_formed(r, _REVOKE_KEYS, group)
               and owndevices._check_revoke(r)][:MAX_CERTS]
    return owndevices._members_of(certs, revokes, group)


def _body(c):
    return {k: v for k, v in c.items() if k != "sig"}


def entries_ok(entries):
    """The short address shows what a bought name shows: an optional main site ("") and path mounts."""
    if not isinstance(entries, dict) or len(entries) > names.MAX_SUB:
        return False
    for k, v in entries.items():
        if k == "":
            if not (isinstance(v, list) and len(v) == 1 and names.target_ok(v[0]) and v[0]["kind"] in names.SITE_KINDS):
                return False
        elif not names.mount_ok(k, v):
            return False
    return True


def make_card(key, idn, entries, t0=None, certs=None, revokes=None, t=None):
    """key: SigningKey of the identity (key.id == idn) or of a member device (then certs/revokes prove the membership)."""
    t = int(t or time.time())
    c = {"v": 1, "idn": idn, "by": key.id, "t": t, "t0": int(min(t0 or t, t)), "entries": entries or {}}
    if key.id != idn:
        c["certs"], c["revokes"] = list(certs or [])[:MAX_CERTS], list(revokes or [])[:MAX_CERTS]
    c["sig"] = key.sign(b"BYTE-idcard|" + canonical(_body(c)))
    return c


def card_valid(c, now=None, revokes=None):
    """`revokes`: revocations this node learned on its own (identity.Peers): a card signed by a removed device that
    leaves its own revocation out does not pass (task dc24)."""
    try:
        if c.get("v") != 1 or not _HEX64.match(c["idn"]) or not _HEX64.match(c["by"]):
            return False
        if not isinstance(c["t"], int) or not isinstance(c["t0"], int) or c["t0"] > c["t"]:
            return False
        if c["t"] > (now or time.time()) + WINDOW or not entries_ok(c["entries"]):
            return False
        if not verify(c["by"], b"BYTE-idcard|" + canonical(_body(c)), c["sig"]):
            return False
        if c["by"] == c["idn"]:
            return True
        known = [r for r in (revokes or []) if isinstance(r, dict)]
        return c["by"] in members_of(c.get("certs"), list(c.get("revokes") or []) + known, c["idn"])
    except (KeyError, TypeError, AttributeError, ValueError):
        return False


class Cards:
    """Identity cards this node knows: idn -> newest card, plus when it first saw each identity (first claim wins)."""

    def __init__(self, path, clock=time.time, peers=None):
        """`peers`: identity.Peers of this node; its learned revocations count against every card (task dc24)."""
        self.path, self.clock, self.peers = path, clock, peers
        self.lock = threading.RLock()
        self.cards, self.seen = {}, {}
        try:
            with open(path, encoding="utf-8") as f:
                d = json.load(f)
            for c in d.get("cards", []):
                if self.valid(c):
                    self.cards[c["idn"]] = c
            self.seen = {k: v for k, v in (d.get("seen") or {}).items() if k in self.cards}
        except (OSError, ValueError, AttributeError):
            pass

    def _save(self):
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"cards": list(self.cards.values()), "seen": self.seen}, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def valid(self, c):
        """card_valid with the revocations this node learned by itself about the card's identity."""
        if not isinstance(c, dict):
            return False
        known = self.peers.proof(c.get("idn"))[1] if self.peers is not None else None
        return card_valid(c, self.clock(), known)

    def add(self, c):
        """-> 'new' (newer than what was known) | 'known' | 'invalid' | 'full'."""
        if not self.valid(c):
            return "invalid"
        with self.lock:
            old = self.cards.get(c["idn"])
            if old and (old["t"], old["sig"]) >= (c["t"], c["sig"]):
                return "known"
            if not old:
                w = words(c["idn"])
                if sum(1 for i in self.cards if words(i) == w) >= PER_ADDRESS:
                    return "full"
                if len(self.cards) >= MAX_CARDS and not self._make_room():
                    return "full"
                self.seen[c["idn"]] = int(self.clock())
            self.cards[c["idn"]] = c
            self._save()
        return "new"

    def _make_room(self) -> bool:
        """Security audit 6373 (26.12.2026): 5000 free keys filled the store for good and every later identity (an honest
        one too) was refused everywhere. Under the lock: the card without entries seen most recently goes (a card with
        nothing at its address is nobody's loss), else nothing."""
        empty = [i for i, c in self.cards.items() if not c.get("entries")]
        if not empty:
            return False
        gone = max(empty, key=lambda i: (self.seen.get(i, 0), i))
        self.cards.pop(gone, None)
        self.seen.pop(gone, None)
        return True

    def rank(self, idn):
        """First claim: the card's own t0, but never earlier than first seen here minus WINDOW (no back-dating)."""
        c = self.cards[idn]
        seen = self.seen.get(idn, c["t0"])
        return (max(c["t0"], seen - WINDOW), idn)

    def find(self, w, check=""):
        """The card behind three words (with check characters: exactly that identity). -> (card, mix_up) or (None, False)."""
        with self.lock:
            hits = [i for i in self.cards if words(i) == w]
            if check:
                hits = [i for i in hits if address.check_chars(i).lower() == check.lower()]
            if not hits:
                return None, False
            hits.sort(key=self.rank)
            return self.cards[hits[0]], len(hits) > 1

    def all(self, n=200):
        with self.lock:
            return [c for c in self.cards.values() if c["entries"]][:n]


class Peers:
    """Other identities, learned from their signed own-devices certificates: device -> identity, identity -> devices."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.groups = {}      # idn -> {"certs": [...], "revokes": [...]}
        self.dev = {}         # device -> idn
        try:
            with open(path, encoding="utf-8") as f:
                for g, v in (json.load(f).get("groups") or {}).items():
                    self.learn(v.get("certs"), v.get("revokes"), save=False)
        except (OSError, ValueError, AttributeError):
            pass

    def _save(self):
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"groups": self.groups}, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def learn(self, certs, revokes, save=True):
        """Takes a proof of membership (a contact's own-devices certificates). -> the identity, or None if nothing checks."""
        if not isinstance(certs, list) or not certs:
            return None
        group = next((c.get("group") for c in certs if isinstance(c, dict) and c.get("root")), None)
        if not isinstance(group, str) or not _HEX64.match(group):
            return None
        with self.lock:
            have = self.groups.get(group) or {"certs": [], "revokes": []}
            keys = {(c.get("device"), c.get("t"), c.get("by")) for c in have["certs"]}
            # only what verifies is merged and kept (security audit 6373: junk with a valid member's device id, or
            # unsigned revocations, filled the 32 slots and shut the real revocation out)
            allc = have["certs"] + [c for c in certs[:MAX_CERTS * 8] if _well_formed(c, _CERT_KEYS, group)
                                    and owndevices._check_cert(c) and (c.get("device"), c.get("t"), c.get("by")) not in keys]
            known_devs = {c.get("device") for c in allc}
            roots = {c.get("device") for c in allc if c.get("root")}
            rkeys = {(r.get("device"), r.get("t"), r.get("by")) for r in have["revokes"]}
            allr = have["revokes"] + [r for r in (revokes or [])[:MAX_CERTS * 8] if _well_formed(r, _REVOKE_KEYS, group)
                                      and r.get("device") in known_devs and (r.get("by") in roots or r.get("by") == r.get("device"))
                                      and owndevices._check_revoke(r) and (r.get("device"), r.get("t"), r.get("by")) not in rkeys]
            valid = members_of(allc, allr, group)
            if not valid:
                return None
            changed = len(allc) != len(have["certs"]) or len(allr) != len(have["revokes"])
            self.groups[group] = {"certs": [c for c in allc if c.get("device") in valid or
                                            any(r.get("device") == c.get("device") for r in allr)][:MAX_CERTS],
                                  "revokes": allr[:MAX_CERTS]}
            for d, i in list(self.dev.items()):
                if i == group and d not in valid:
                    del self.dev[d]
            for d in valid:
                self.dev[d] = group
            if changed and save:
                self._save()
        return group

    def of(self, dev):
        with self.lock:
            return self.dev.get(dev)

    def devices(self, idn):
        with self.lock:
            return [d for d, i in self.dev.items() if i == idn]

    def proof(self, idn):
        with self.lock:
            g = self.groups.get(idn)
            return (list(g["certs"]), list(g["revokes"])) if g else ([], [])
