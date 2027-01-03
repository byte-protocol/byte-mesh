"""Explorer for the app: what this node knows about the network, read from its own ledger (no extra server, no chain).

BYTE has no blocks. A transaction is a signed receipt {from, to, amount, counter, reference}; the list of redeemed
receipts is gossiped on every link (balance.py). The explorer shows that list as transactions, the node's own events
(settled rounds, invoices, links) instead of blocks, the balance of every known account and network figures.
- Rounds (task 6329, owner 26.12.2026 «why no blocks?»): what a chain calls a block is a ROUND here (mesh/rounds.py,
  600 s, certified by the chip places, minted the same everywhere). The node's «round» events (settled, empty, dead,
  stuck, replaced; not the repeated «open» waiting lines) are part of the events list, with the fields «round» and
  «how», so the Explorer shows every round like a block list; the ledger itself has no block, only receipts.

- Time: a receipt carries no time. The node notes the moment it first heard each receipt (explorer_seen.json in the
  data folder). Receipts heard before this module existed get the time of the matching own payment event, if there is
  an unambiguous one, otherwise none (the app shows "earlier").
- Kind from the reference: "" payment or gift, "name:x"/"renew:x"/"namefee:<record>" name fee to the rule account, paid out again with the next round (the rule
  account without a key since 15.12.2026; the Team fund before), 32 hex characters
  relay settlement (an invoice reference), from the Genesis issuer: genesis allocation.
- Round reward (task 27a7): receipts of the rule account «reward:<r>» are kind «reward» with the role of their chip
  (relay = drawn relays, confirm = stakers by stake, route = wage tickets paid out, start = equal shares at the start);
  the wage tickets INTO the rule account («route:<r>») are kind «ticket».
- Big numbers: amounts and balances pass 2^53, JSON numbers lose digits in the app; every amount has a text twin
  («amount_text», «balance_text», «supply_text») with the exact digits.
- Fee: BYTE takes no transaction fee. What a relay earns is its own receipt (kind relay), shown as such.
- Throughput: bytes over all open links, sampled at each call, as kbit/s over the last samples.
"""
import json
import os
import re
import threading
import time

from . import lottery, names, reward
from .balance import fingerprint, receipt_id

SEEN_FILE = "explorer_seen.json"
SAVE_EVERY_S = 10
TX_MAX = 60
EVENTS_MAX = 40
ROUNDS_MAX = 20         # the newest rounds are always part of the list, however many links came and went (task 6329)
PAST_BYTES = 512_000    # tail of events.jsonl read after a restart (about 5 h of a busy node; 96 KB held no round at all)
ACCOUNTS_MAX = 30
_RELAY_REF = re.compile(r"(relay:-?\d+:)?[0-9a-f]{32}")   # «relay:<round>:<hex>» since the fair network (lottery.relay_reference), bare hex before


def relay_ref(reference) -> bool:
    """Is this receipt a relay settlement (an invoice reference), not a payment somebody made on purpose?"""
    return bool(_RELAY_REF.fullmatch(str(reference or "")))


def note_of(reference) -> str:
    """The note a payer wrote on a receipt (`POST /api/pay {note}` -> reference «note:<text>»), else empty."""
    r = str(reference or "")
    return r[5:].strip() if r.startswith("note:") else ""
# events that are no transaction but show what the network did (the "blocks" of a chain-less network); «round» = a
# settled, empty, waiting or replaced round of the rule (rounds.py), the nearest thing BYTE has to a block (task 6329)
EVENT_KINDS = {"reconcile", "invoice_out", "paid", "earned", "sent", "received", "gift_in", "gift_out", "online",
               "link", "connected", "disconnected", "name", "error", "start", "genesis", "call", "round"}


def _now() -> float:
    return time.time()   # own name so a test can move the clock past a network start


def shown(e) -> bool:
    """Is this node event part of the explorer's list? Every kind of EVENT_KINDS, but of the round events not the «open»
    ones («Round 77: no certificate yet …», repeated every quarter round while a round waits: 1916 of 2343 round events of
    the PC on 26.12.2026) and not the «certificate assembled from the votes held here» step (self_certified) that comes
    right before the settled line of the same round; a round appears once, when it is settled, empty, dead, stuck or
    replaced (task 6329)."""
    return e.get("type") in EVENT_KINDS and not (e.get("type") == "round" and e.get("how") in ("open", "self_certified"))


def _with_rounds(events):
    """The newest EVENTS_MAX events plus the newest ROUNDS_MAX round events (oldest first): a phone that connects and
    disconnects every minute would otherwise push every round out of the list within the hour (the PC's log on
    26.12.2026: 40 newest events, 0 rounds, although 13 rounds stood in the last 550 lines)."""
    tail = events[-EVENTS_MAX:]
    rounds = [e for e in events if e.get("type") == "round"][-ROUNDS_MAX:]
    keep = {id(e) for e in tail} | {id(e) for e in rounds}
    return [e for e in events if id(e) in keep]


class Explorer:
    def __init__(self, node):
        self.n = node
        self.lock = threading.Lock()
        self.seen = {}          # receipt id -> first heard (unix time)
        self.known = {}         # account -> last device name heard in an offer (names stay after the device left)
        self.saved_at = 0.0
        self.dirty = False
        self.samples = []       # (time, total link bytes)
        self.wrapped = None
        try:
            with open(os.path.join(node.data_dir, SEEN_FILE), encoding="utf-8") as f:
                d = json.load(f)
            self.seen = {k: float(v) for k, v in d.get("seen", {}).items()}
            self.known = {k: str(v)[:32] for k, v in d.get("names", {}).items()}
        except (OSError, ValueError, AttributeError):
            self.seen, self.known = {}, {}
        self.past = self._past_events()
        self.watch()

    # --- time of first hearing ---
    def watch(self):
        """Stamp every receipt the ledger records from now on (the ledger may be created after the node starts)."""
        led = self.n.ledger
        if not led or self.wrapped is led:
            return
        record = led._record

        def stamped(q, *a, _record=record, **kw):
            _record(q, *a, **kw)
            with self.lock:
                if receipt_id(q) not in self.seen:
                    self.seen[receipt_id(q)] = time.time()
                    self.dirty = True
        led._record = stamped
        self.wrapped = led
        self._backfill()

    def _backfill(self):
        """Receipts heard before the explorer existed get the time of their payment event, only where it is unambiguous:
        own payments - the n-th own payment event belongs to the n-th own receipt, only if all amounts match one by one;
        payments to me - in the order heard, the next "received"/"gift_in"/"earned" event with the same amount (a receipt
        that only came by gossip has no event and keeps no time). No time rather than a wrong one."""
        led = self.n.ledger
        with led.lock:
            heard = list(led.redeemed.values())
        mine = sorted((q for q in heard if q["from"] == led.k.id and not q["reference"]), key=lambda q: q["counter"])
        to_me = [q for q in heard if q["to"] == led.k.id and q["from"] != led.g["issuer"]]
        if all(receipt_id(q) in self.seen for q in mine + to_me):
            return
        out, inc = [], []
        try:
            with open(os.path.join(self.n.data_dir, "events.jsonl"), encoding="utf-8") as f:
                for line in f:
                    if not any(w in line for w in ('"sent"', '"gift_out"', '"received"', '"gift_in"', '"earned"')):
                        continue
                    e = json.loads(line)
                    if not e.get("amount") or not e.get("t"):
                        continue
                    if e.get("type") in ("sent", "gift_out"):     # signed even when not yet accepted
                        out.append(e)
                    elif e.get("type") in ("received", "gift_in", "earned"):
                        inc.append(e)
        except (OSError, ValueError):
            return
        found = {}
        if len(out) == len(mine) and all(int(e["amount"]) == q["amount"] for e, q in zip(out, mine)):
            found.update((receipt_id(q), float(e["t"])) for e, q in zip(out, mine))
        i = 0
        for q in to_me:
            j = next((j for j in range(i, min(i + 4, len(inc))) if int(inc[j]["amount"]) == q["amount"]), None)
            if j is not None:
                found[receipt_id(q)] = float(inc[j]["t"])
                i = j + 1
        with self.lock:
            for k, t in found.items():
                self.seen.setdefault(k, t)
            self.dirty = bool(found) or self.dirty

    def _past_events(self):
        """The node keeps its events only in memory: after a restart the explorer shows the last ones from events.jsonl."""
        try:
            with open(os.path.join(self.n.data_dir, "events.jsonl"), "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - PAST_BYTES))
                lines = f.read().decode("utf-8", "replace").splitlines()[1:]
        except OSError:
            return []
        out = []
        for line in lines:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if shown(e):
                out.append(e)
        return _with_rounds(out)

    def _save(self):
        if not self.dirty or time.time() - self.saved_at < SAVE_EVERY_S:
            return
        with self.lock:
            data, self.dirty, self.saved_at = {"seen": dict(self.seen), "names": dict(self.known)}, False, time.time()
        p = os.path.join(self.n.data_dir, SEEN_FILE)
        try:
            with open(p + ".tmp", "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(p + ".tmp", p)
        except OSError:
            self.dirty = True

    # --- helpers ---
    def _names(self):
        """account -> device name, from the signed offers (topology), remembered ones and this node itself"""
        out = dict(self.known)
        for a in list(self.n.topo.values()):
            if a.get("account"):
                out[a["account"]] = a.get("name") or ""
            for m in a.get("members") or []:
                if isinstance(m, dict) and m.get("id"):
                    out[m["id"]] = str(m.get("name") or "web")[:32]
        out[self.n.account.id] = self.n.name
        out[names.FEE_TO] = "Round reward (mints, pays fees out again)"   # nobody's key; since 0.67 it mints (task 85c1), fees join the reward (15:07)
        out[names.TEAM_ACCOUNT] = "Team fund"           # name fees before 15.12.2026
        if any(self.known.get(a) != b for a, b in out.items()):
            with self.lock:
                self.known.update(out)
                self.dirty = True
        # what a person reads is the @name (owner 1.1.2027 21:18), never the automatic device name BYTE-<word><2 hex>; the
        # device name stays only where an account holds no handle yet
        try:
            nicks = {} if getattr(self.n, "lab_names", False) else self.n.names.main_nicks()
        except Exception:
            nicks = {}
        return {a: nicks.get(a) or b for a, b in out.items()}

    def _kind(self, q):
        led = self.n.ledger
        r = q.get("reference") or ""
        if q["from"] == led.g["issuer"]:
            return "genesis"
        if q["from"] == reward.RULE_ACCOUNT:
            return "reward"
        if q["to"] == reward.RULE_ACCOUNT and r.startswith(lottery.ROUTE_PREFIX):
            return "ticket"
        if r.startswith(("name:", "renew:", names.FEE_REF)):
            return "name"
        if _RELAY_REF.fullmatch(r):
            return "relay"
        return "pay"

    def _throughput(self):
        t = time.time()
        total = sum(l.bytes_out + l.bytes_in for l in list(self.n.links.values()) if l.open)
        with self.lock:
            self.samples = [s for s in self.samples if t - s[0] < 60] + [(t, total)]
            first = self.samples[0]
        dt = t - first[0]
        return round(max(0, total - first[1]) * 8 / 1000 / dt, 1) if dt >= 2 else None

    def _events(self):
        now = [e for e in list(self.n.events) if shown(e)]
        first = now[0].get("t", 0) if now else float("inf")
        ev = [e for e in self.past if e.get("t", 0) < first] + now
        start = getattr(getattr(self.n, "rounds", None), "start", None)
        if start and float(start) <= _now():   # once this network runs, rounds settled before its start belong to an earlier
            ev = [e for e in ev if e.get("type") != "round" or e.get("t", 0) >= float(start)]   # network (the log survives a
        return _with_rounds(ev)                 # restart from zero: PC 26.12.2026, rounds 74-76 of the old block next to «round 0 runs»)

    # --- the view ---
    def view(self, d=None):
        d = d or {}
        led = self.n.ledger
        self.watch()
        q = str(d.get("q") or "").strip().lower()[:80]
        try:
            limit = max(1, min(int(d.get("limit") or TX_MAX), 200))
        except (TypeError, ValueError):
            limit = TX_MAX
        acc_names = self._names()
        me = self.n.account.id
        st = {"me": {"account": me, "name": self.n.name, "node": self.n.signing_key.id,
                     "balance": led.balance() if led else None,
                     "balance_text": str(led.balance()) if led else None,
                     "earned": self.n.counters.get("earned", 0), "paid": self.n.counters.get("paid", 0),
                     "sent": self.n.counters.get("payments_out", 0) + self.n.counters.get("gifted_out", 0),
                     "received": self.n.counters.get("payments_in", 0) + self.n.counters.get("gifted_in", 0),
                     "price": int(self.n.cfg.get("price", 0)), "relaying": not self.n.cfg.get("pause_relay")}}
        links = [l for l in list(self.n.links.values()) if l.open]
        topo = list(self.n.topo.values())
        st["net"] = {"nodes": len({a.get("id") for a in topo} | {self.n.signing_key.id}),
                     "links": len(links),
                     "relays": sum(1 for a in topo if not a.get("relay_paused") and a.get("links")),
                     "exits": sum(1 for a in topo if a.get("exit")),
                     "kbit_s": self._throughput(),
                     "link_bytes": sum(l.bytes_out + l.bytes_in for l in links),
                     "relayed_bytes": self.n.counters.get("relayed_bytes", 0),
                     "kinds": sorted({l.kind for l in links}),
                     "online": bool(self.n.online)}
        st["events"] = [{"t": e.get("t"), "type": e.get("type"), "text": e.get("text", "")[:160],
                         **({"amount": e["amount"]} if e.get("amount") else {}),
                         **({"round": e["round"]} if e.get("round") is not None else {}),   # a round of the rule (task 6329)
                         # what the round paid out: issuance (new BYTE) and fees (paid in by name fees etc.), apart (task e5bb)
                         **({"issuance": str(e["issuance"]), "fees": str(e.get("fees") or 0)} if e.get("issuance") is not None else {}),
                         # where that fee pot came from: the name claims and renewals behind it (task a9ed)
                         **({"fee_from": e["fee_from"]} if isinstance(e.get("fee_from"), dict) else {}),
                         **({"how": e["how"]} if e.get("how") else {})}
                        for e in self._events()[::-1]]
        if not led:
            st.update(ledger=False, tx=[], accounts=[], network=None, found=None)
            return st
        with led.lock:
            entries = list(led.redeemed.values())
            waiting = list(led.waiting)
            bal = {a: led.incoming.get(a, 0) - led.outgoing.get(a, 0)
                   for a in set(led.incoming) | set(led.outgoing)}
        count = {}
        for x in entries:
            count[x["from"]] = count.get(x["from"], 0) + 1
            count[x["to"]] = count.get(x["to"], 0) + 1
        supply, cap = led.total_supply(), led.max_supply()
        # the rule account mints from nothing (task 85c1): in - out is minus the circulation, no balance anybody holds, so
        # it is no row in the account list (task 0e32: the lab showed «-940 EB» as an account)
        hidden = {led.g["issuer"], reward.RULE_ACCOUNT}
        # `tx` counts the receipts THIS device still keeps: an adopted checkpoint folds older receipts into per-account sums
        # (checkpoint_body), so the number differs from device to device and shrinks after a checkpoint (task 909d, finding
        # G12: PC 214, phone 215, status 218 a minute later). `checkpoint` names the epoch of the adopted checkpoint, so the
        # app can say «kept here since checkpoint N» instead of «in this network»; `tx` is the same number as status `receipts`.
        cp = led.checkpoint["checkpoint"]["epoch"] if led.checkpoint else None
        st["network"] = {"id": led.network, "name": led.g.get("name"), "supply": supply,
                         "supply_text": str(supply), "max_supply": cap, "max_supply_text": None if cap is None else str(cap),   # None: no upper bound (fine halving, then a tail)
                         
                         "tx": len(entries), "waiting": len(waiting), "checkpoint": cp,
                         "accounts": sum(1 for a, b in bal.items() if a not in hidden and (b or count.get(a)))}

        def row(x, status):
            rid = receipt_id(x)
            k = self._kind(x)
            return {"id": fingerprint(x), "rid": rid, "from": x["from"], "to": x["to"],
                    "from_name": "Genesis" if k == "genesis" else acc_names.get(x["from"], ""),
                    "to_name": acc_names.get(x["to"], ""), "amount": x["amount"], "amount_text": str(x["amount"]), "kind": k,
                    **({"role": str((x.get("chip") or {}).get("role") or ""), "fee_part": str(reward.fee_part(x))} if k == "reward" else {}),
                    # a relay receipt to me that mostly paid for serving (the exit to the internet, own pages): the
                    # receipt itself carries no role, the node noted it when it settled the invoice (task 909d)
                    **({"source": self.n.earn.mark_of(rid)} if k == "relay" and x["to"] == me and getattr(self.n, "earn", None)
                       and self.n.earn.mark_of(rid) else {}),
                    "ref": (x.get("reference") or "")[:40], "t": self.seen.get(rid), "status": status,
                    "fee": 0, "dir": "out" if x["from"] == me else "in" if x["to"] == me else None}
        rows = [row(x, "confirmed") for x in entries] + [row(x, "waiting") for x in waiting]
        order = {id(r): i for i, r in enumerate(rows)}   # without a time: the order the ledger heard them
        rows.sort(key=lambda r: (r["t"] or 0, order[id(r)]), reverse=True)
        st["tx"] = rows[:limit]
        st["tx_mine"] = [r for r in rows if r["dir"]][:limit]
        st["accounts"] = sorted(({"account": a, "name": acc_names.get(a, ""), "balance": b, "balance_text": str(b), "tx": count.get(a, 0),
                                  "me": a == me}
                                 for a, b in bal.items() if a not in hidden and (b or count.get(a))),
                                key=lambda r: -r["balance"])[:ACCOUNTS_MAX]
        st["found"] = None
        if q:
            hit_acc = [r for r in st["accounts"] if r["account"].startswith(q) or (q in r["name"].lower())]
            if not hit_acc:
                hit_acc = [{"account": a, "name": acc_names.get(a, ""), "balance": b, "balance_text": str(b), "tx": count.get(a, 0),
                            "me": a == me} for a, b in bal.items()
                           if a.startswith(q) or q in acc_names.get(a, "").lower()][:10]
            accs = {h["account"] for h in hit_acc}
            hit_tx = [r for r in rows if r["id"].startswith(q) or r["rid"].startswith(q) or q in r["ref"]
                      or r["from"] in accs or r["to"] in accs][:60]   # newest first, like the list
            st["found"] = {"q": q, "tx": hit_tx, "accounts": hit_acc}
        self._save()
        return st
