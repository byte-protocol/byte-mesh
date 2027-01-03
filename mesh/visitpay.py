"""BYTE «Visitors get paid»: the owner of a site pays every visitor a fixed amount for opening it (task 2b3b, 1.1.2027).

The negative visitor price. The positive one («Visitors pay», cfg "host", mesh/pricing.py host_rate) charges a visitor per
byte the host delivers; this one turns it round: the owner sets an amount per visit and a budget, and its node pays each
visitor once per site and day with a normal signed receipt (Node.pay, the same way as every payment). Service level only:
no network rule, no consensus, no round and no mint changes. docs/HOSTING.md «Visitors get paid».

- Owner setting (node data dir visitpay.json): {amount, budget, spent}. It holds for every own public site of this node
  (Shares of kind page with state «own»; republished copies never pay). amount 0 or budget used up = «Free» again: the
  offer no longer announces it and a visit earns nothing. The budget is a ceiling, not money set aside: each reward comes
  out of the owner's balance when it is paid; a balance below the amount pays nothing.
- Offer: `visit_pay` {amount, sites: [first 16 hex of each site id]} while budget and balance cover one more visit. The
  visitor's app reads it BEFORE it loads the site and says «This site pays you X BYTE for visiting».
- Claim: after the site is shown the visitor's node sends a request of kind `visit` {sid} to the owner with the sender
  proof of the onion («BYTE-direct» over the reply key, as the file grants): the owner pays that device, nobody else, and
  only with a visit ticket: the owner's node puts a one-time ticket into the head of every page of an own site it
  delivers while visits earn (the paid site way of task 37d2, request kind `site`; the page may travel behind relays
  without the visitor's id), the visitor's node keeps it (node.site_fetch) and asks with it within VISIT_WINDOW_S. A claim
  without a page the owner delivered earns nothing; a ticket is used once.
- Once per visitor account (and per device) per site and day (UTC day). Own devices and the own account get nothing, so a
  loop of own fetches cannot drain or inflate anything. The reward is reserved before it is paid and given back to the
  budget when the payment could not even start (no route, unknown device).
- History: the note of the receipt is «Paid for visiting <site>»; the visitor's History shows it as is, the owner's as
  «Paid a visitor of <site>» (byte-app ui/history.js).
Limits: a visit is a page the owner delivered to a proven device (a copy read from the free share flood or from the
visitor's own store earns nothing); the per-account-per-day rule and the budget bound what one account or all of them can
take. A swarm of new accounts that really fetch the site can take up to the budget: the owner decides the amount and the
budget with that in mind.
"""
import json
import os
import threading
import time

from . import units

KIND = "visit"
MAX_SITES = 50                  # in the offer
PAID_KEEP_DAYS = 3              # the «once a day» list keeps this many days
NOTE_PREFIX = "Paid for visiting "
VISIT_WINDOW_S = 30 * 60        # a visit ticket is good this long
TICKETS_MAX = 5000
ASK_TIMEOUT_S = 30


def day(t=None):
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() if t is None else t))


def offer_ok(v):
    """The shape of a foreign `visit_pay` offer field: {amount: int > 0, sites: [str]}."""
    return (isinstance(v, dict) and type(v.get("amount")) is int and v["amount"] > 0 and isinstance(v.get("sites"), list)
            and len(v["sites"]) <= MAX_SITES and all(isinstance(s, str) and len(s) <= 64 for s in v["sites"]))


class VisitPay:
    """Lives in a mesh node (node.visitpay): the owner side (settings, offer, serve) and the visitor side (check, claim)."""

    def __init__(self, node):
        self.node = node
        self.path = os.path.join(node.data_dir, "visitpay.json")
        self.lock = threading.RLock()
        self.cfg = {"amount": 0, "budget": 0, "spent": 0}
        self.paid = {}      # owner: "sid16|who|day" -> time (who = account or device id)
        self.asked = {}     # visitor: "sid16|day" -> {"state", "amount", "t", "text"}
        self.log = []       # owner: the last paid visits {t, sid, site, to, amount, state}
        self.tickets = {}   # owner: ticket -> (sid16, time) handed out with a delivered page (memory only, used once)
        self.held = {}      # visitor: sid16 -> (ticket, time) the owner gave with the last page it delivered here
        try:
            d = json.load(open(self.path, encoding="utf-8"))
            self.cfg.update({k: int(d.get("cfg", {}).get(k, 0) or 0) for k in ("amount", "budget", "spent")})
            self.paid = dict(d.get("paid") or {})
            self.asked = dict(d.get("asked") or {})
            self.log = list(d.get("log") or [])[-50:]
        except (OSError, ValueError, TypeError, AttributeError):
            pass

    def save(self):
        with self.lock:
            keep = {day(time.time() - 86400 * i) for i in range(PAID_KEEP_DAYS)}
            self.paid = {k: v for k, v in self.paid.items() if k.rsplit("|", 1)[-1] in keep}
            self.asked = {k: v for k, v in self.asked.items() if k.rsplit("|", 1)[-1] in keep}
            d = {"cfg": self.cfg, "paid": self.paid, "asked": self.asked, "log": self.log[-50:]}
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, self.path)

    # ---------- owner ----------
    def left(self):
        with self.lock:
            return max(0, int(self.cfg["budget"]) - int(self.cfg["spent"]))

    def active(self):
        """The amount a visit earns now, 0 when off, the budget is used up or the balance does not cover it."""
        with self.lock:
            a = int(self.cfg["amount"])
        if a <= 0 or self.left() < a:
            return 0
        ledger = getattr(self.node, "ledger", None)
        try:
            if not ledger or ledger.balance() < a:
                return 0
        except Exception:   # noqa: BLE001 - no balance view yet: nothing announced
            return 0
        return a

    def own_sites(self):
        """{sid: title} of the own public sites (republished copies of others' sites are not ours to pay for)."""
        out = {}
        st = self.node.shares.store
        for sid in self.node.hosted_sites(500):
            it = st.items.get(sid) or {}
            if it.get("state") == "own":
                out[sid] = str((it.get("card") or {}).get("title") or (it.get("manifest") or {}).get("title") or "a site")
        return out

    def ticket_for(self, sid):
        """{"visit_ticket": t} for the head of a page of an own site this node delivers while a visit earns, else {}.
        The page may travel behind relays without the visitor's device id (node.browse hide_sender): the ticket is what
        proves the visit later, when the visitor asks for its reward with its id (it has to name it to be paid)."""
        sid = str(sid or "")
        if not self.active() or sid not in self.own_sites():
            return {}
        t, now = os.urandom(16).hex(), time.time()
        with self.lock:
            self.tickets[t] = (sid[:16], now)
            if len(self.tickets) > TICKETS_MAX:
                self.tickets = {k: v for k, v in self.tickets.items() if now - v[1] < VISIT_WINDOW_S}
        return {"visit_ticket": t}

    def got(self, sid, ticket):
        """Visitor: the owner's ticket that came with a page of `sid` (node.site_fetch)."""
        if isinstance(ticket, str) and 0 < len(ticket) <= 64:
            with self.lock:
                self.held[str(sid)[:16]] = (ticket, time.time())

    def offer(self):
        a = self.active()
        if not a:
            return None
        sites = list(self.own_sites())[:MAX_SITES]
        return {"amount": a, "sites": [s[:16] for s in sites]} if sites else None

    def set(self, amount=None, budget=None, reset=False):
        """The owner's setting. amount 0 = off (Free). `budget` = the whole sum for all visits from now on (what is spent
        so far starts at 0 again when the budget is set anew)."""
        with self.lock:
            if amount is not None:
                amount = int(amount)
                if amount < 0:
                    raise ValueError("The amount per visit cannot be below 0")
                if amount and amount < units.MIN_RECEIPT:
                    raise ValueError(f"The smallest amount per visit is {units.fmt(units.MIN_RECEIPT)} BYTE")
                self.cfg["amount"] = amount
            if budget is not None:
                budget = int(budget)
                if budget < 0:
                    raise ValueError("The budget cannot be below 0")
                self.cfg["budget"], self.cfg["spent"] = budget, 0
            if reset:
                self.cfg["spent"] = 0
        self.save()
        self.node.seq += 1   # the offer says it at the next round of offers
        return self.view()

    def _who_is_own(self, dev, acc):
        node = self.node
        if dev == node.signing_key.id or (acc and node.ledger and acc == node.account.id):
            return True
        own = set(node.own.members())
        if dev in own:
            return True
        topo = {**node.known_offers, **node.topo}
        return bool(acc) and any((topo.get(d) or {}).get("account") == acc for d in own)

    def serve(self, a, sender, proven):
        """A visitor's node asks for its reward (request kind `visit`). Answers at once; the payment follows."""
        node = self.node
        if not (sender and proven):
            return {"granted": False, "text": "A visit reward goes only to a device that proves who it is"}
        sid = str(a.get("sid", ""))[:64]
        sites = self.own_sites()
        full = next((s for s in sites if s == sid or (len(sid) >= 16 and s.startswith(sid))), None)
        if full is None:
            return {"granted": False, "text": "This site is not one of the owner's sites"}
        topo = {**node.known_offers, **node.topo}
        acc = (topo.get(sender) or {}).get("account")
        if not acc:
            return {"granted": False, "text": "Unknown visitor"}
        if self._who_is_own(sender, acc):
            return {"granted": False, "own": True, "text": "Your own devices get no visit reward"}
        today = day()
        keys = [f"{full[:16]}|{acc}|{today}", f"{full[:16]}|{sender}|{today}"]
        with self.lock:
            if any(k in self.paid for k in keys):
                return {"granted": False, "again": True, "text": "This visit was already paid today"}
        with self.lock:
            tk = self.tickets.get(str(a.get("ticket") or ""))
        if not tk or tk[0] != full[:16] or time.time() - tk[1] > VISIT_WINDOW_S:
            return {"granted": False, "text": "Open the site first: the reward follows a visit this site delivered to you"}
        amount = self.active()
        if not amount:
            return {"granted": False, "text": "This site pays nothing for a visit right now"}
        with self.lock:
            if any(k in self.paid for k in keys):
                return {"granted": False, "again": True, "text": "This visit was already paid today"}
            if self.left() < amount:
                return {"granted": False, "text": "The budget of this site is used up"}
            if self.tickets.pop(str(a.get("ticket") or ""), None) is None:   # used once, also by two asks at the same time
                return {"granted": False, "text": "Open the site first: the reward follows a visit this site delivered to you"}
            for k in keys:
                self.paid[k] = time.time()
            self.cfg["spent"] += amount
            entry = {"t": int(time.time()), "sid": full[:16], "site": sites[full][:60], "to": node.name_of(sender),
                     "amount": amount, "state": "paying"}
            self.log.append(entry)
        self.save()
        note = (NOTE_PREFIX + sites[full])[:80]
        threading.Thread(target=self._pay, args=(sender, amount, note, keys, entry), daemon=True,
                         name="visit-pay").start()
        return {"granted": True, "amount": amount, "text": f"This site pays you {units.fmt(amount)} BYTE for visiting"}

    def _pay(self, dev, amount, note, keys, entry):
        try:
            out = self.node.pay(dev, amount, note=note)
            entry["state"] = (out.get("stat") or {}).get("state") or "sent"
            entry["rid"] = (out.get("stat") or {}).get("rid")
        except Exception as e:   # noqa: BLE001 - nothing was debited (no route, unknown device): the budget gets it back
            with self.lock:
                for k in keys:
                    self.paid.pop(k, None)
                self.cfg["spent"] = max(0, self.cfg["spent"] - amount)
            entry["state"], entry["text"] = "failed", str(e)[:160]
        self.save()
        try:
            self.node.event("visit_pay", f"Paid a visitor of «{entry['site']}» {units.fmt(amount)} BYTE ({entry['state']})",
                            amount=amount)
        except Exception:   # noqa: BLE001
            pass

    # ---------- visitor ----------
    def owner_of(self, sid):
        """(owner device id, its visit_pay offer) of the site `sid`, or (None, None)."""
        node = self.node
        topo = {**node.known_offers, **node.topo}
        it = node.shares.store.items.get(sid) or {}
        host = (it.get("card") or {}).get("host")
        cands = [host] if host else []
        cands += [k for k, v in topo.items() if k != host and offer_ok(v.get("visit_pay"))
                  and sid[:16] in v["visit_pay"]["sites"]]
        for k in cands:
            v = (topo.get(k) or {}).get("visit_pay")
            if offer_ok(v) and sid[:16] in v["sites"]:
                return k, v
        return None, None

    def check(self, sid):
        """What the app shows before the site loads: {pays, amount, amount_text, state, text}."""
        sid = str(sid or "")[:64]
        k, v = self.owner_of(sid)
        with self.lock:
            done = self.asked.get(f"{sid[:16]}|{day()}")
        if not k or k == self.node.signing_key.id:
            return {"pays": False, **({"state": done["state"], "text": done.get("text", "")} if done else {})}
        own = k in set(self.node.own.members())
        out = {"pays": not own, "own": own, "amount": v["amount"], "amount_text": units.fmt(v["amount"]),
               "owner": self.node.name_of(k)}
        if done:
            out.update(state=done["state"], text=done.get("text", ""), t=done.get("t", 0))
        else:
            out["text"] = f"This site pays you {units.fmt(v['amount'])} BYTE for visiting"
        return out

    def claim(self, sid, relays=None):
        """After the site is shown: ask its owner for the reward (once a day per site; again after a failure). `relays`:
        the Relays choice the app made for this site (the same as for its pages)."""
        node = self.node
        sid = str(sid or "")[:64]
        key = f"{sid[:16]}|{day()}"
        with self.lock:
            done = self.asked.get(key)
            if done and done["state"] in ("asked", "paid", "again", "own"):
                return dict(done, repeat=True)
        k, v = self.owner_of(sid)
        if not k or k == node.signing_key.id:
            return {"state": "none", "text": "This site pays nothing for a visit"}
        if k in set(node.own.members()):
            r = {"state": "own", "text": "Your own devices get no visit reward", "t": int(time.time())}
        else:
            with self.lock:
                tk = self.held.get(sid[:16])
            if not tk or time.time() - tk[1] > VISIT_WINDOW_S:
                return {"state": "refused", "text": "Open the site first: the reward follows a visit this site delivered to you"}
            w = node.routes_for("send", {"type": KIND, "node": k}, 4096, relays).get("chosen")
            if not w:
                return {"state": "failed", "text": "The owner of this site is not reachable right now"}
            try:
                head, _, _ = node.request(w["hops"], 0, {"kind": KIND, "sid": sid, "ticket": tk[0]}, 4096,
                                          time_limit=ASK_TIMEOUT_S)
            except Exception as e:   # noqa: BLE001
                return {"state": "failed", "text": str(e)[:160]}
            if head.get("granted"):
                r = {"state": "asked", "amount": int(head.get("amount", 0)), "t": int(time.time()),
                     "text": f"This site pays you {units.fmt(int(head.get('amount', 0)))} BYTE for visiting · on its way"}
            else:
                st = "again" if head.get("again") else "own" if head.get("own") else "refused"
                r = {"state": st, "text": str(head.get("text") or head.get("error") or "refused")[:160], "t": int(time.time())}
        with self.lock:
            if r["state"] != "refused":
                self.asked[key] = r
        self.save()
        return r

    # ---------- app ----------
    def view(self):
        with self.lock:
            c = dict(self.cfg)
            log = list(self.log[-10:])
        a = self.active()
        return {"amount": c["amount"], "budget": c["budget"], "spent": c["spent"], "left": self.left(),
                "amount_text": units.fmt(c["amount"]), "budget_text": units.fmt(c["budget"]),
                "spent_text": units.fmt(c["spent"]), "left_text": units.fmt(self.left()),
                "on": bool(a), "paused": bool(c["amount"]) and not a, "visits": len(self.log), "log": log,
                "min": units.MIN_RECEIPT, "unit": units.UNITS_PER_BYTE}

    def api(self, method, path, d):
        p = path[len("/api/visitpay"):].strip("/")
        if method == "GET" or p == "":
            return self.view()
        if p == "set":
            return self.set(d.get("amount"), d.get("budget"), bool(d.get("reset")))
        if p == "check":
            return self.check(d.get("sid"))
        if p == "claim":
            return self.claim(d.get("sid"), d.get("relays"))
        raise ValueError("unknown request")
