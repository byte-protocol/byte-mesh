"""The node's part of «one identity» (owner 16.12.2026, tasks c1d7/0218): short address, identity cards, chat per identity.

A mixin of node.Node (kept apart so the node file stays readable). What it does:
- `identity_status` / `identity_mount`: my short address `three-words.id.byte` and what it shows (path mounts, signed
  identity card, mesh/identity.py); `id_resolve`: such an address -> the same answer as `names.resolve` (status, targets,
  mount, path), from the local cards, else asked from the neighbours (TTL 3), offline from the cache.
- Chat and contacts per identity: a contact and a chat message carry my own-devices certificates (`own`) once, so the
  other side learns which devices are me (identity.Peers). A contact accepted on one of my devices is a contact of all of
  them (the contact book syncs between own devices), a message goes to whichever device of the person is in reach, and
  every message in or out is copied to my other devices (`own_chat`: over the direct link at once, else as an onion; on
  every new link with an own device the last CHAT_SYNC messages and the contact book are compared). A copy is never sent
  again by the device that holds it; ticks (delivered, read) follow the original.
"""
import hashlib
import json
import os
import threading
import time

from . import identity, names
from .crypto import canonical, random_bytes

CHAT_SYNC = 200            # messages compared when an own device connects (direct link)
CHAT_SYNC_RELAYED = 20     # messages per onion to an own device that is not a neighbour (paid per byte)
ID_TTL = 3                 # hops an identity-card query travels
ID_RECHECK_S = 60          # a short address answered from the cache asks the neighbours again after this (newest card wins)
PROOF_MAX = 6000           # bytes of own-devices certificates that ride inside a contact message (about 8 devices)


class IdentityNode:
    def _id_init(self):
        self.peers = identity.Peers(os.path.join(self.data_dir, "identities.json"))
        self.idcards = identity.Cards(os.path.join(self.data_dir, "idcards.json"), peers=self.peers)   # learned revocations count
        self.idcard_seen, self.idcard_replies = {}, {}
        self._own_out = {}          # own device -> chat entries not handed over yet
        self._own_told = {}         # own device -> hash of the contact book it got last
        self._own_fp = {}           # chat key -> fingerprint of the entry my other devices know (push only changes)
        self._proof_sent = {}       # peer device -> hash of my own-devices proof it got (sent once, again when it changes)
        self._own_lock = threading.RLock()
        self.contact_book.on_change = lambda: self._own_push([])

    # ---------- my identity and its short address ----------
    def identity_key(self):
        """The identity = the key of my own-devices group (opened by the first device with its account key), or my account."""
        return self.own.group() or self.account.id

    def _my_card(self):
        return self.idcards.cards.get(self.identity_key())

    def identity_status(self):
        idn = self.identity_key()
        c, mix = self.idcards.find(identity.words(idn))
        mine = self._my_card()
        return {"idn": idn, "address": identity.short(idn), "full": identity.short(idn, True),
                "words": identity.words(idn).replace("-", " "), "check": identity.short(idn, True).split(".")[0][-4:].upper(),
                "first": bool(c and c["idn"] == idn) or not c, "mix_up": bool(mix),
                "entries": (mine or {}).get("entries", {}), "devices": len(self.own.members()) or 1,
                "public": bool(mine and mine.get("entries"))}

    def identity_mount(self, key, kind="content", value=None):
        """Shows something at my short address: key "" = the main site, "<folder>", "app/<prog>", "live/<channel>";
        value None takes it off. The newest card of my identity is the base, so my devices never undo each other."""
        key = str(key or "").strip().strip("/").lower()
        cur = self._my_card()
        entries = {k: list(v) for k, v in ((cur or {}).get("entries") or {}).items()}
        if value:
            entries[key] = [{"kind": kind, "value": str(value)}]
        else:
            entries.pop(key, None)
        if not identity.entries_ok(entries):
            raise ValueError("This cannot be shown there (app/ is for programs, live/ for live channels, a folder for a site)")
        idn = self.identity_key()
        signer = self.account if idn == self.account.id else self.signing_key
        certs, revokes = self.own.snapshot() if idn != self.account.id else ([], [])
        t = max(int(time.time()), (cur["t"] + 1) if cur else 0)   # two changes in the same second: the newer one still wins
        card = identity.make_card(signer, idn, entries, t0=(cur or {}).get("t0"), certs=certs, revokes=revokes, t=t)
        if self.idcards.add(card) != "new":
            raise ValueError("The identity card was not taken")
        self._idcards_send([card])
        return self.identity_status()

    def _idcards_send(self, cards, except_id=None):
        for x in list(self.links.values()):
            if x.id != except_id and x.open:
                try:
                    x.send({"type": "idcards", "cards": cards})
                except OSError:
                    pass

    def _take_idcards(self, source, cards):
        new = [c for c in (cards or [])[:200] if self.idcards.add(c) == "new"]
        if new:
            self._idcards_send(new, source.id if source else None)

    def _idcard_query(self, l, header):
        rid, w = header.get("rid"), str(header.get("words", ""))[:80]
        if not rid or rid in self.idcard_seen or len(self.idcard_seen) > 2000:
            return
        self.idcard_seen[rid] = (time.time(), l)
        with self.idcards.lock:
            hits = [c for c in self.idcards.cards.values() if identity.words(c["idn"]) == w][:identity.PER_ADDRESS]
        if hits:
            l.send({"type": "idcard_reply", "rid": rid, "cards": hits})
        if header.get("ttl", 0) > 1:
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send({"type": "idcard_query", "rid": rid, "words": w, "ttl": header["ttl"] - 1})
                    except OSError:
                        pass

    def _idcard_reply(self, l, header):
        rid = header.get("rid")
        cards = [c for c in (header.get("cards") or [])[:identity.PER_ADDRESS] if self.idcards.add(c) != "invalid"]
        if rid in self.idcard_replies:
            self.idcard_replies[rid].extend(cards)
            return
        back = self.idcard_seen.get(rid)
        if back and back[1] is not None and back[1].open and cards:
            back[1].send({"type": "idcard_reply", "rid": rid, "cards": cards})

    def id_resolve(self, text, wait=2.0):
        """lime-river-fox.id.byte[/path] -> like names.resolve: {status, name, owner, targets, mount, path, proof, idn}."""
        p = identity.parse(text)
        if not p:
            return {"status": "invalid", "text": text, "reason": "Not a short address (three words, then .id.byte)"}
        w, check, segs = p
        c, mix = self.idcards.find(w, check)
        if c and self.links:   # from the cache now; the neighbours are asked again in the background (a newer card wins)
            checked = self.__dict__.setdefault("_idcard_checked", {})
            if time.time() - checked.get(w, 0) > ID_RECHECK_S:
                checked[w] = time.time()
                rid = random_bytes(8).hex()
                self.idcard_seen[rid] = (time.time(), None)   # my own query: replies land in the cache, nothing is sent back
                for x in list(self.links.values()):
                    try:
                        x.send({"type": "idcard_query", "rid": rid, "words": w, "ttl": ID_TTL})
                    except OSError:
                        pass
        if not c and self.links:
            rid = random_bytes(8).hex()
            self.idcard_replies[rid] = []
            for x in list(self.links.values()):
                try:
                    x.send({"type": "idcard_query", "rid": rid, "words": w, "ttl": ID_TTL})
                except OSError:
                    pass
            end = time.time() + wait
            while time.time() < end and not self.idcard_replies[rid]:
                time.sleep(0.05)
            time.sleep(0.15)
            self.idcard_replies.pop(rid, None)
            c, mix = self.idcards.find(w, check)
        name = w + ("-" + check if check else "") + ".id"
        if not c:
            return {"status": "free" if not check else "no-entry", "name": name, "sub": "", "short": True, "targets": [],
                    "note": "Nobody shows anything at this short address (or it is not in reach right now)"}
        key, targets, rest = names.mount_of(c["entries"], segs, lambda e: e.get("", []))
        return {"status": "active" if targets else "no-entry", "name": name, "sub": "", "owner": c["idn"], "idn": c["idn"],
                "targets": targets or [], "mount": key, "path": "/".join(rest), "proof": [c], "confirmed": True,
                "short": True, "mix_up": bool(mix), "full": identity.short(c["idn"], True)}

    # ---------- other identities (learned from contact and chat messages) ----------
    def _own_proof(self, limit=None):
        """My own-devices certificates: the proof that this device belongs to my identity (None without a group, or when
        it is larger than `limit` bytes)."""
        if not self.own.group():
            return None
        certs, revokes = self.own.snapshot()
        proof = {"certs": certs, "revokes": revokes}
        if limit and len(canonical(proof)) > limit:
            return None
        return proof

    def _proof_for(self, dev, limit=None):
        """The proof for a message to `dev`: once, and again whenever my devices changed (nothing when there is no group)."""
        proof = self._own_proof(limit)
        if not proof:
            return None
        h = hashlib.sha256(canonical(proof)).hexdigest()
        if self._proof_sent.get(dev) == h:
            return None
        self._proof_sent[dev] = h
        return proof

    def _learn_proof(self, dev, proof):
        """A proof that came with a message from `dev`: kept if it really shows `dev` as a member. -> the identity."""
        if not isinstance(proof, dict) or not dev:
            return None
        g = self.peers.learn(proof.get("certs"), proof.get("revokes"))
        if g and dev in self.peers.devices(g):
            with self.contact_book.lock:
                e = self.contact_book.items.get(dev)
                if e and e.get("idn") != g and e.get("state") == "accepted":
                    e["idn"] = g
                    self.contact_book._save()
            return g
        return None

    def idn_of(self, dev):
        if dev in self.own.members():
            return self.own.group()
        return self.peers.of(dev)

    def identity_contact(self, dev):
        """The entry of my contact book that stands for `dev`'s person: `dev` itself, or another device of the same
        identity I accepted (on this or on another of my devices). None if the person is no contact."""
        cb = self.contact_book
        if not dev or cb.is_blocked(dev):
            return None
        if cb.state(dev):
            return dev
        g = self.peers.of(dev)
        if not g:
            return None
        with cb.lock:
            for d, e in cb.items.items():
                if e.get("state") == "accepted" and (e.get("idn") == g or self.peers.of(d) == g):
                    return d
        return None

    def identity_accepted(self, dev):
        """`dev` is a contact through its identity: another device of a person I accepted (not `dev` itself)."""
        c = self.identity_contact(dev)
        return bool(c) and c != dev and self.contact_book.is_accepted(c)

    def identity_reach(self, dev):
        """`dev`, or another device of the same person that is in reach right now (a message to a person, not a device)."""
        if not dev or dev in self.topo:
            return dev
        g = self.peers.of(dev)
        if g:
            for d in self.peers.devices(g):
                if d in self.topo and d != self.signing_key.id:
                    return d
        return dev

    def identity_devices(self, dev):
        """All devices of `dev`'s identity I know of (`dev` itself at least)."""
        g = self.idn_of(dev)
        devs = (list(self.own.members()) if g and g == self.own.group() else self.peers.devices(g)) if g else []
        return sorted(set(devs) | {dev})

    # ---------- my own devices share the chat and the contact book ----------
    @staticmethod
    def _chat_key(c):
        return "%s|%s|%s" % (c.get("direction"), c.get("peer_id"), c.get("mid") or c.get("seq"))

    @staticmethod
    def _chat_fp(c):
        return "%s|%s|%s|%s" % (c.get("state"), c.get("note"), bool(c.get("read")), c.get("route"))

    def _own_peer(self, c):
        """A message between two of my own devices (the PC writes to the Ultrabook): it stays on those two devices and is
        never copied to the group. Copied, the PC got its own message back from the Ultrabook as «in» from itself, a chat
        named after the PC in its own chat list (owner's PC 1.1.2027 14:44, «BYTE-Brook06 · Generalprobe 6 PC->laptop»)."""
        p = c.get("peer_id")
        return bool(p) and (p == self.signing_key.id or p in self.own.members())

    @staticmethod
    def _clean_entry(c):
        return {k: v for k, v in c.items() if isinstance(k, str) and k not in ("sending", "seen_from") and not k.startswith("_")}

    def _own_changed(self):
        """Called after every chat write: the entries that changed since the last push go to my other devices. A copy
        (an entry that came from another own device) is pushed only when it was read here (the only tick a copy makes)."""
        if not self.own.group():
            return
        changed = []
        with self.lock:
            for c in self.chat[-CHAT_SYNC:]:
                if c.get("direction") not in ("in", "out") or not c.get("peer_id") or c.get("peer") == "SMS":
                    continue
                if (c.get("copy") and not c.get("read")) or self._own_peer(c):
                    continue
                k, fp = self._chat_key(c), self._chat_fp(c)
                if self._own_fp.get(k) != fp:
                    self._own_fp[k] = fp
                    changed.append(self._clean_entry(c))
        if changed:
            self._own_push(changed)

    def _own_push(self, entries):
        """New or changed chat entries (and the contact book, if it changed) to every other own device."""
        me = self.signing_key.id
        others = [d for d in self.own.members() if d != me]
        if not others:
            return
        with self._own_lock:
            for d in others:
                q = self._own_out.setdefault(d, [])
                for c in entries:
                    k = self._chat_key(c)
                    q[:] = [x for x in q if self._chat_key(x) != k] + [c]
                del q[:-CHAT_SYNC]
        for d in others:
            threading.Thread(target=self._own_flush, args=(d,), daemon=True).start()

    def _own_payload(self, d, items):
        book = self.contact_book.sync_out()
        h = hashlib.sha256(canonical(book)).hexdigest()
        out = {"type": "own_chat", "items": items, "from_name": self.name}
        if self._own_told.get(d) != h:
            out["contacts"] = book
        return out, h

    def _own_flush(self, d):
        """Hands the waiting entries to own device `d`: over a direct link at once, else as an onion (tried in _tick)."""
        with self._own_lock:
            if self._own_out.get("_busy_" + d):
                return
            items = list(self._own_out.get(d) or [])
            self._own_out["_busy_" + d] = True
        try:
            l = self.links.get(d)
            if not (l and l.open) and d in self.topo:
                items = items[-CHAT_SYNC_RELAYED:]   # over relays every byte is paid: the newest entries, the rest follows
            msg, h = self._own_payload(d, items)
            if not items and "contacts" not in msg:
                return
            if l and l.open:
                l.send(msg)
            elif d in self.topo:
                r = self.routes_for("send", {"type": "payment", "node": d}, 4000, 0)   # my own device: no relays needed
                if not r["chosen"]:
                    return
                header, _, _ = self.request(r["chosen"]["hops"], 0, dict(msg, kind="own_chat", **{"from": self.signing_key.id}),
                                            600, time_limit=30)
                if header.get("ok") is False:
                    return
            else:
                return
            with self._own_lock:
                self._own_told[d] = h
                left = self._own_out.get(d) or []
                done = {self._chat_key(x): json.dumps(x, sort_keys=True) for x in items}
                self._own_out[d] = [x for x in left if done.get(self._chat_key(x)) != json.dumps(x, sort_keys=True)]
        except Exception:   # noqa: BLE001   # tried again by the tick
            pass
        finally:
            with self._own_lock:
                self._own_out.pop("_busy_" + d, None)

    def _own_tick(self):
        members = self.own.members()
        for d in [k for k, q in list(self._own_out.items()) if not k.startswith("_busy_") and q]:
            if d in members:
                threading.Thread(target=self._own_flush, args=(d,), daemon=True).start()
        t_now = time.time()
        for k in [k for k, w in list(self.idcard_seen.items()) if t_now - w[0] > 60]:
            self.idcard_seen.pop(k, None)

    def _own_chat_sync(self, l):
        """An own device connected: it gets the last messages and my contact book (it keeps what it has)."""
        if l.id not in self.own.members() or l.id == self.signing_key.id:
            return
        with self.lock:
            items = [self._clean_entry(c) for c in self.chat[-CHAT_SYNC:]
                     if c.get("direction") in ("in", "out") and c.get("peer_id") and c.get("peer") != "SMS"
                     and not (c.get("copy") and not c.get("read")) and not self._own_peer(c)]
        with self._own_lock:
            self._own_told.pop(l.id, None)
        try:
            msg, h = self._own_payload(l.id, items)
            l.send(msg)
            self._own_told[l.id] = h
        except (OSError, ValueError):
            pass

    def _own_chat_in(self, dev, header):
        """Entries from one of my own devices: copies are added (never sent again from here), ticks updated."""
        if dev not in self.own.members() or dev == self.signing_key.id:
            return False
        if isinstance(header.get("contacts"), dict):
            self.contact_book.sync_in(header["contacts"])
        added = changed = 0
        with self.lock:
            # copies of messages between my own devices (older nodes sent them): gone, the originals stay
            n0 = len(self.chat)
            self.chat[:] = [c for c in self.chat if not (c.get("copy") and self._own_peer(c))]
            changed += n0 - len(self.chat)
            have = {self._chat_key(c): c for c in self.chat}
            for c in (header.get("items") or [])[:CHAT_SYNC]:
                if not isinstance(c, dict) or c.get("direction") not in ("in", "out") or not c.get("peer_id") or self._own_peer(c):
                    continue
                c = self._clean_entry(c)
                c["text"] = str(c.get("text", ""))[:2000]
                k = self._chat_key(c)
                old = have.get(k)
                if old is None:
                    c["copy"] = True
                    c.setdefault("on", str(header.get("from_name") or "")[:40])
                    if c["direction"] == "out" and c.get("state") in ("sending", "outbox", "in_transit"):
                        c["state"], c["note"] = "outbox", "Waiting on your other device"
                    self.chat.append(c)
                    have[k] = c
                    self._own_fp[k] = self._chat_fp(c)   # known to the sender already: not pushed back
                    added += 1
                    continue
                before = self._chat_fp(old)
                if c.get("read") and not old.get("read"):
                    old["read"] = True
                if old.get("copy"):
                    for x in ("state", "note", "route"):
                        if x in c and old.get(x) != c[x]:
                            old[x] = c[x]
                    if old.get("state") not in ("outbox", "sending") and "note" not in c:
                        old.pop("note", None)
                if self._chat_fp(old) != before:
                    changed += 1
                    self._own_fp[k] = self._chat_fp(old)
        if added or changed:
            self._save_chat()
        return True
