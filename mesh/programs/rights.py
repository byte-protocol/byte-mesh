"""Rights and quotas of a hosted program (docs/PROGRAMS.md «What a program may do»).

A program asks for rights in its manifest (`wants`); the OWNER grants them when installing and can lower every number
later. Nothing is granted by itself: a program without a `pay` grant cannot send a single BYTE, one without a `net`
grant never reaches the internet. Quotas that reset every day are counted in `Allowance` (pay_today, net_today).

grants = {
  "pay":   {"on": bool, "per_day": units, "per_call": units},    send BYTE from the owner's balance, within limits (units: 1 BYTE = 100, mesh/units.py)
  "net":   {"on": bool, "hosts": ["rpc.example.org"], "per_day": bytes}   outgoing HTTPS to listed hosts only
  "store": {"bytes": int},                                           its own key-value store (nothing else on disk)
  "http":  {"on": bool, "response_max": bytes},                      answer requests from the BYTE network
  "cpu":   {"fuel_per_event", "ms_per_event", "events_per_minute", "memory_mb"},
  "tick_seconds": int (0 = never)                                    the program is woken this often
}
"""
import datetime
import re

HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)*$")

DEFAULTS = {
    "pay": {"on": False, "per_day": 0, "per_call": 0},
    "net": {"on": False, "hosts": [], "per_day": 20 * 1048576},
    "store": {"bytes": 1048576},
    "http": {"on": True, "response_max": 1048576},
    "cpu": {"fuel_per_event": 200_000_000, "ms_per_event": 2000, "events_per_minute": 600, "memory_mb": 16},
    "tick_seconds": 0,
}
CEILING = {   # a host never grants more than this, whatever is asked (the owner's device must stay usable)
    "pay": {"per_day": 10 ** 14, "per_call": 10 ** 14},   # units (10^12 BYTE)
    "net": {"per_day": 1024 * 1048576, "hosts": 20},
    "store": {"bytes": 64 * 1048576},
    "http": {"response_max": 8 * 1048576},
    "cpu": {"fuel_per_event": 5_000_000_000, "ms_per_event": 30000, "events_per_minute": 6000, "memory_mb": 256},
    "tick_seconds": 86400,
}
MIN_TICK = 5


def _int(v, lo, hi, default):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def clean_hosts(hosts):
    out = []
    for h in hosts if isinstance(hosts, (list, tuple)) else []:
        h = str(h).strip().lower()
        h = h.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if h and HOST_RE.match(h) and h not in out:
            out.append(h)
        if len(out) >= CEILING["net"]["hosts"]:
            break
    return out


def clean(g):
    """Any dict (manifest `wants` or the owner's choice) -> a complete, bounded grants dict."""
    g = g if isinstance(g, dict) else {}
    pay = g.get("pay") if isinstance(g.get("pay"), dict) else {}
    net = g.get("net") if isinstance(g.get("net"), dict) else {}
    store = g.get("store") if isinstance(g.get("store"), dict) else {}
    http = g.get("http") if isinstance(g.get("http"), dict) else {}
    cpu = g.get("cpu") if isinstance(g.get("cpu"), dict) else {}
    out = {
        "pay": {"on": bool(pay.get("on", False)),
                "per_day": _int(pay.get("per_day"), 0, CEILING["pay"]["per_day"], 0),
                "per_call": _int(pay.get("per_call"), 0, CEILING["pay"]["per_call"], 0)},
        "net": {"on": bool(net.get("on", False)), "hosts": clean_hosts(net.get("hosts")),
                "per_day": _int(net.get("per_day"), 0, CEILING["net"]["per_day"], DEFAULTS["net"]["per_day"])},
        "store": {"bytes": _int(store.get("bytes"), 0, CEILING["store"]["bytes"], DEFAULTS["store"]["bytes"])},
        "http": {"on": bool(http.get("on", DEFAULTS["http"]["on"])),
                 "response_max": _int(http.get("response_max"), 1024, CEILING["http"]["response_max"], DEFAULTS["http"]["response_max"])},
        "cpu": {"fuel_per_event": _int(cpu.get("fuel_per_event"), 1_000_000, CEILING["cpu"]["fuel_per_event"], DEFAULTS["cpu"]["fuel_per_event"]),
                "ms_per_event": _int(cpu.get("ms_per_event"), 100, CEILING["cpu"]["ms_per_event"], DEFAULTS["cpu"]["ms_per_event"]),
                "events_per_minute": _int(cpu.get("events_per_minute"), 1, CEILING["cpu"]["events_per_minute"], DEFAULTS["cpu"]["events_per_minute"]),
                "memory_mb": _int(cpu.get("memory_mb"), 1, CEILING["cpu"]["memory_mb"], DEFAULTS["cpu"]["memory_mb"])},
        "tick_seconds": _int(g.get("tick_seconds"), 0, CEILING["tick_seconds"], 0),
    }
    if 0 < out["tick_seconds"] < MIN_TICK:
        out["tick_seconds"] = MIN_TICK
    if out["pay"]["per_call"] == 0 or out["pay"]["per_day"] == 0:
        out["pay"]["on"] = False
    if not out["net"]["hosts"]:
        out["net"]["on"] = False
    if out["pay"]["on"] and out["pay"]["per_call"] > out["pay"]["per_day"]:
        out["pay"]["per_call"] = out["pay"]["per_day"]
    return out


def from_wants(wants):
    """What the manifest asks for, as the proposal shown to the owner: everything asked is ON (the owner confirms)."""
    w = wants if isinstance(wants, dict) else {}
    g = clean(w)
    if isinstance(w.get("pay"), dict) and (w["pay"].get("per_day") or w["pay"].get("per_call")):
        g["pay"]["on"] = g["pay"]["per_day"] > 0 and g["pay"]["per_call"] > 0
    if isinstance(w.get("net"), dict) and clean_hosts(w["net"].get("hosts")):
        g["net"]["on"] = True
    return g


def sentences(g):
    """The grants in plain English for the app (one line each)."""
    g = clean(g)
    out = []
    if g["pay"]["on"]:
        out.append(f"May send up to {g['pay']['per_day']:,} BYTE per day from your balance ({g['pay']['per_call']:,} per payment)".replace(",", "'"))
    else:
        out.append("Cannot send BYTE")
    if g["net"]["on"]:
        out.append("May reach the internet, only: " + ", ".join(g["net"]["hosts"]) + f" ({g['net']['per_day'] // 1048576} MB per day)")
    else:
        out.append("No internet access")
    out.append(f"Keeps up to {max(1, g['store']['bytes'] // 1048576)} MB of its own data; no files, no other programs")
    out.append(f"CPU {g['cpu']['ms_per_event'] / 1000:g} s and {g['cpu']['memory_mb']} MB memory per event, at most {g['cpu']['events_per_minute']} events per minute")
    if g["tick_seconds"]:
        out.append(f"Wakes up every {g['tick_seconds']} s")
    out.append("Answers requests from the BYTE network" if g["http"]["on"] else "Answers no requests from the network")
    return out


def host_allowed(g, host):
    host = (host or "").lower().rstrip(".")
    return g["net"]["on"] and any(host == h or host.endswith("." + h) for h in g["net"]["hosts"])


class Allowance:
    """Daily counters (UTC day) kept in the program's state: {"day": "2026-12-14", "pay": n, "net": bytes}."""

    def __init__(self, state):
        self.s = state

    def _day(self):
        d = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        if self.s.get("day") != d:
            self.s.update(day=d, pay=0, net=0)
        return d

    def pay(self, g, amount):
        """Check and book a payment of `amount`; returns an error text or None."""
        self._day()
        if not g["pay"]["on"]:
            return "this program is not allowed to send BYTE (grant «pay» is off)"
        if amount <= 0:
            return "amount must be positive"
        if amount > g["pay"]["per_call"]:
            return f"amount {amount} is above the program's limit per payment ({g['pay']['per_call']})"
        if self.s.get("pay", 0) + amount > g["pay"]["per_day"]:
            return f"the program's daily limit of {g['pay']['per_day']} BYTE would be exceeded (sent today: {self.s.get('pay', 0)})"
        self.s["pay"] = self.s.get("pay", 0) + amount
        return None

    def unpay(self, amount):
        self.s["pay"] = max(0, self.s.get("pay", 0) - amount)

    def net(self, g, nbytes):
        self._day()
        if self.s.get("net", 0) + nbytes > g["net"]["per_day"]:
            return f"the program's internet quota of {g['net']['per_day']} bytes per day is used up"
        self.s["net"] = self.s.get("net", 0) + nbytes
        return None

    def today(self):
        self._day()
        return {"pay": self.s.get("pay", 0), "net": self.s.get("net", 0)}
