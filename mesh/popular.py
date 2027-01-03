"""Anonymous popularity of domains, counted at the exit and spread through the mesh in the offers.

Privacy: only a counter per domain and per DAY is kept (no user, no full URL, no time of day, no path, no query).
An exit publishes a domain only once it has at least MIN_CALLS calls in the last DAYS days; below that nothing
leaves the device. The app shows a list only when real numbers exist (no invented ones).
"""
import json
import os
import re
import threading
import time
import urllib.parse

MIN_CALLS = 5      # a domain is shown / published only from this many calls on
DAYS = 7           # window
TOP = 12           # entries per offer and in the list
PER_EXIT_CAP = 1000   # one exit can add at most this much per domain (a single lying node cannot dominate)
_DOMAIN = re.compile(r"^(?=.{4,100}$)([a-z0-9-]{1,63}\.)+[a-z]{2,24}$")
_NUMERIC = re.compile(r"^[0-9.]+$")


def domain_of(url):
    """Host name without «www.», lowercase; None for anything that is not an ordinary public domain."""
    try:
        h = (urllib.parse.urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if h.startswith("www."):
        h = h[4:]
    if not _DOMAIN.match(h) or _NUMERIC.match(h) or h.endswith((".local", ".internal", ".localhost", ".lan")):
        return None
    return h


def _day(t=None):
    return time.strftime("%Y-%m-%d", time.gmtime(t if t is not None else time.time()))


class Popular:
    def __init__(self, path=None):
        self.path = path
        self.days = {}   # "YYYY-MM-DD" -> {domain: calls}
        self.lock = threading.Lock()
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    self.days = {d: {k: int(v) for k, v in m.items()} for d, m in json.load(f).items()}
            except (OSError, ValueError, AttributeError):
                self.days = {}
        self._prune()

    def _prune(self):
        keep = {_day(time.time() - i * 86400) for i in range(DAYS)}
        self.days = {d: m for d, m in self.days.items() if d in keep}

    def count(self, url):
        d = domain_of(url)
        if not d:
            return
        with self.lock:
            self._prune()
            day = self.days.setdefault(_day(), {})
            day[d] = day.get(d, 0) + 1
            if self.path:
                tmp = self.path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(self.days, f)
                os.replace(tmp, self.path)

    def published(self):
        """What this exit lets into its offer: [[domain, calls], …], only domains with at least MIN_CALLS."""
        with self.lock:
            self._prune()
            total = {}
            for m in self.days.values():
                for d, n in m.items():
                    total[d] = total.get(d, 0) + n
        top = sorted(((d, n) for d, n in total.items() if n >= MIN_CALLS), key=lambda x: (-x[1], x[0]))[:TOP]
        return [[d, n] for d, n in top]


def clean(entries):
    """Offers come from other nodes: accept only well-formed [[domain, calls]] (at most TOP, capped numbers)."""
    out = []
    if not isinstance(entries, list):
        return out
    for e in entries[:TOP]:
        if (isinstance(e, (list, tuple)) and len(e) == 2 and isinstance(e[0], str) and _DOMAIN.match(e[0])
                and isinstance(e[1], int) and not isinstance(e[1], bool) and e[1] >= MIN_CALLS):
            out.append([e[0], min(e[1], PER_EXIT_CAP)])
    return out


def merge(lists):
    """Sums the lists of several exits (one list per exit); sorted by calls, only from MIN_CALLS on."""
    total = {}
    for lst in lists:
        for d, n in clean(lst):
            total[d] = total.get(d, 0) + n
    top = sorted(((d, n) for d, n in total.items() if n >= MIN_CALLS), key=lambda x: (-x[1], x[0]))[:TOP]
    return [{"domain": d, "calls": n} for d, n in top]
