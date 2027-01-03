"""Where the earnings of this device come from (task 909d, owner 23.12.2026 12:18): four sources, each in total,
today and over 7 days, so the app can say it apart on the Relay page («Earned from») and in History («Where your balance
comes from», one badge per row).

 1. relay    - the wage for passing on encrypted data in the mesh (`counters.earned - counters.forwarded`, net since
               task e4bf), minus what the gateway and the host earned (below)
 2. reward   - the round reward of the chip place (place lot, roles relay / route / start of the rule receipts,
               mesh/rounds.py `paid_periods`)
 3. gateway  - the exit to the internet: what others paid this device for fetching web pages / streams for them
 4. stake    - the stakers' share of the round reward (role confirm, mesh/rounds.py)
 (hosting    - pages, sites, programs, search and live channels served from this device: shown only when it is not 0)

How gateway and hosting are told apart from relaying (the node bills every hop the same way): the invoice of a
neighbour covers everything it owes me, relayed bytes and served requests alike, and the receipt that answers it
carries a reference without a role (`relay:<round>:<hex>`). So the node keeps, per neighbour, how much of its receivable
came from SERVING a request as the exit (`web`, `tcp`) or as the host (`page`, `site`, `search`, `app`, live, files):
`serve()` in `Node._destination`. When a receipt settles an invoice, `settle()` books the money gateway first, hosting
next, the rest is relaying - the same order-of-settlement rule as `onward` / `forwarded` on the paying side.

Relaying today / this week comes from the net counter itself (task 4c8f, findings P1 / M1 / W7 / R2 of 23.12.2026):
every call of `state()` notes where `counters.earned - counters.forwarded` stands, per local day its start and its last
value (`net_days`), so today = what the net counter grew by today minus today's gateway and hosting parts. Until 0.106
the relay bucket was fed only by `settle()` and `forwarded()`, and the PC showed «Relay 8.91 kB today» under a hero of
24.16 MB: the big receipts of an update copy reached the counter but never the bucket, and a Laptop that forwarded
nothing today stood at «0 B today» next to «1.37 MB earned today». One number, one source now; the app's hero, Home card
and «Earned from» read this block.

Days are local calendar days (like the app's EARN list), kept KEEP_DAYS; the totals of gateway and hosting live here
(`earn_days.json`), relaying comes from the counters, the round reward from rounds.json. Display only: no rule, no
price and no receipt changes. Values are units (units.UNITS_PER_BYTE per BYTE); the state carries them as digit strings (exact above
2^53, like `paid_by_role`).
"""
import json
import os
import threading
import time

KEEP_DAYS = 14
SOURCES = ("relay", "reward", "gateway", "stake", "hosting")
EXIT_KINDS = ("web", "tcp")
HOST_KINDS = ("page", "site", "search", "search_submit", "app")
FILE = "earn_days.json"


def source_of(request) -> str:
    """The source a served request belongs to: gateway (exit to the internet), hosting (own pages, sites, programs,
    search, live channels, shared files) or relay (delivery of chats, payments, app messages: part of relaying)."""
    a = request if isinstance(request, dict) else {}
    kind = a.get("kind")
    if a.get("to"):
        return "relay"
    if kind in EXIT_KINDS:
        return "gateway"
    if kind in HOST_KINDS or (isinstance(kind, str) and (kind.startswith("live") or kind.startswith("file"))):
        return "hosting"
    return "relay"


def day_key(t=None) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(time.time() if t is None else t))


def words(split) -> str:
    """What a receipt paid for, for the event line: «relaying», «the internet exit», «pages»."""
    s = {k: int(v) for k, v in (split or {}).items() if int(v or 0) > 0}
    names = {"relay": "relaying", "gateway": "the internet exit", "hosting": "visits to your pages"}   # the app: «Earned from visits»
    return " and ".join(names[k] for k in ("relay", "gateway", "hosting") if k in s) or "relaying"


class Earnings:
    def __init__(self, data_dir, clock=time.time):
        self.path = os.path.join(data_dir, FILE) if data_dir else None
        self.lock = threading.Lock()
        self.clock = clock
        self.days = {}       # day -> {source: units}: what gateway and hosting brought in on that local day
        self.net_days = {}   # day -> {base, last}: the net relay counter at the start of the local day and where it stands
        self.totals = {}     # source -> units since this file exists (gateway, hosting; relay and reward come from elsewhere)
        self.due = {}        # neighbour link id -> {gateway: units, hosting: units}: served, waiting for the invoice to be paid
        self.marks = {}      # receipt id -> gateway | hosting: receipts to me that were mostly for serving (explorer, history)
        self._load()

    # ---------- state on disk ----------
    def _load(self):
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            self.days = {str(k): {s: int(v) for s, v in x.items()} for k, x in (d.get("days") or {}).items() if isinstance(x, dict)}
            self.net_days = {str(k): {"base": int(x.get("base", 0)), "last": int(x.get("last", 0))}
                             for k, x in (d.get("net") or {}).items() if isinstance(x, dict)}
            self.totals = {str(k): int(v) for k, v in (d.get("totals") or {}).items()}
            self.marks = {str(k): str(v) for k, v in (d.get("marks") or {}).items()}
        except (OSError, ValueError, TypeError, AttributeError):
            pass

    def save(self):
        if not self.path:
            return
        with self.lock:
            self._prune()
            d = {"days": self.days, "net": self.net_days, "totals": self.totals, "marks": dict(list(self.marks.items())[-500:])}
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(d, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def _prune(self):
        old = day_key(self.clock() - KEEP_DAYS * 86400)
        for k in [k for k in self.days if k < old]:
            del self.days[k]
        for k in [k for k in self.net_days if k < old]:
            del self.net_days[k]

    # ---------- booking ----------
    def add(self, source, units, t=None, save=True):
        """`units` of `source` came in (or, negative, left) at time t (now)."""
        units = int(units)
        if not units:
            return
        k = day_key(self.clock() if t is None else t)
        with self.lock:
            day = self.days.setdefault(k, {})
            day[source] = day.get(source, 0) + units
            if source in ("gateway", "hosting"):
                self.totals[source] = max(0, self.totals.get(source, 0) + units)
        if save:
            self.save()

    def serve(self, link_id, source, units):
        """A request was served for the neighbour `link_id` as `source` (gateway or hosting): that much of my receivable
        to it is service, not relaying. Relay (delivery of chats, payments) needs no note."""
        units = int(units)
        if source not in ("gateway", "hosting") or units <= 0:
            return
        with self.lock:
            d = self.due.setdefault(link_id, {})
            d[source] = d.get(source, 0) + units

    def settle(self, link_id, amount, rid=None) -> dict:
        """A receipt of `amount` units answered my invoice to `link_id`: gateway first, hosting next, the rest is relaying.
        Books the day and the totals; a receipt that was mostly service is marked (explorer, history). Returns the split."""
        amount = max(0, int(amount))
        with self.lock:
            d = self.due.get(link_id) or {}
            g = min(amount, d.get("gateway", 0))
            h = min(amount - g, d.get("hosting", 0))
            if d:
                d["gateway"] = d.get("gateway", 0) - g
                d["hosting"] = d.get("hosting", 0) - h
                if not d["gateway"] and not d["hosting"]:
                    self.due.pop(link_id, None)
        split = {"relay": amount - g - h, "gateway": g, "hosting": h}
        for s in ("gateway", "hosting"):   # relaying is read off the net counter itself (note_net), never booked here
            self.add(s, split[s], save=False)
        if rid and (g or h) and max(g, h) * 2 >= amount:
            with self.lock:
                self.marks[str(rid)] = "gateway" if g >= h else "hosting"
        self.save()
        return split

    def note_net(self, net, t=None) -> bool:
        """Where the net relay counter (counters.earned - counters.forwarded) stands now: the local day keeps where it
        started and where it stands, so today = what the counter grew by today, whichever path the money took (a receipt
        that settled an invoice, an update copy paid for, money paid on to the next hop lowers it again). The first look
        of a new day starts where the last known day ended: what grew in between counts as today. A counter that fell
        below the day's start (new network, counters reset) starts the day anew. True when something changed."""
        net = max(0, int(net))
        k = day_key(self.clock() if t is None else t)
        with self.lock:
            d = self.net_days.get(k)
            if d is None:
                last = self.net_days[max(self.net_days)]["last"] if self.net_days else net
                self.net_days[k] = {"base": min(last, net), "last": net}
                return True
            changed = False
            if net < d["base"]:
                d["base"] = net
                changed = True
            if net != d["last"]:
                d["last"] = net
                changed = True
            return changed

    def mark_of(self, rid):
        return self.marks.get(str(rid))

    # ---------- what the app shows ----------
    def _day_of(self, source, k) -> int:
        """What `source` brought in on local day k (units, never below 0). Relaying = the net counter's growth of that
        day minus the day's gateway and hosting parts (they are inside the counter too)."""
        x = self.days.get(k, {})
        if source != "relay":
            return max(0, x.get(source, 0))
        d = self.net_days.get(k)
        grew = max(0, d["last"] - d["base"]) if d else 0
        return max(0, grew - max(0, x.get("gateway", 0)) - max(0, x.get("hosting", 0)))

    def period(self, source, total) -> dict:
        """{total, today, week} as digit strings; today and the week from the day buckets (never below 0)."""
        now = self.clock()
        today = day_key(now)
        week = {day_key(now - i * 86400) for i in range(7)}
        with self.lock:
            t = self._day_of(source, today)
            w = sum(self._day_of(source, k) for k in week)
        tot = max(0, int(total if total is not None else self.totals.get(source, 0)))
        return {"total": str(tot), "today": str(min(t, tot)), "week": str(min(w, tot))}

    def state(self, relay_net, rounds=None) -> dict:
        """The `earn` block of /api/status. `relay_net` = counters.earned - counters.forwarded (units); the gateway's and
        the host's part is taken out of it. `rounds` = Rounds.paid_periods() ({reward, stake}, each {total, today, week}
        digit strings) or None (no round reward on this network). Notes the net counter for today's bucket first."""
        if self.note_net(relay_net):
            self.save()
        g, h = self.totals.get("gateway", 0), self.totals.get("hosting", 0)
        relay = max(0, int(relay_net) - g - h)
        out = {"relay": self.period("relay", relay), "gateway": self.period("gateway", g), "hosting": self.period("hosting", h)}
        for k in ("reward", "stake"):
            p = (rounds or {}).get(k) or {"total": "0", "today": "0", "week": "0"}
            out[k] = {x: str(p.get(x, "0")) for x in ("total", "today", "week")}
            # of which from FEES (name fees, network fees paid out again; task e5bb), the rest is issuance (new BYTE)
            f = p.get("fees") or {}
            out[k]["fees"] = {x: str(f.get(x, "0")) for x in ("total", "today", "week")}
        out["total"] = {x: str(sum(int(out[s][x]) for s in SOURCES)) for x in ("total", "today", "week")}
        out["days"] = KEEP_DAYS
        return out
