"""Open updates: versions without a release key, rebuilt by anybody, chosen by every user (task 7d10, built in f8fe).

owner 15.12.2026 17:38: «Think about what is best.» BYTE must keep running when the owner stops making updates (like
Bitcoin after Satoshi): open code, anybody may build and propose versions, every user decides which version runs on the
device, nobody is forced. 17:39: no sponsoring of relay costs by a code page; free only directly neighbour to neighbour
from the neighbour's own copy, everything over relays at the normal price per byte; overload solved without limits.
17:41: compatible app changes = everybody installs when they like, old and new run side by side; rule changes (ledger,
round reward) = confirmers signal readiness, the rule switches on when a large majority of the stake agrees, otherwise
it is a split. No veto for the owner or any single key.

Four pieces, all of them rules that are the same for everybody (no list kept by anybody, no limit, no special period):

1. VERSION = a Publish. A version is the signed manifest of its PUBLISHER (any key; the old release key is one of many):
   commit, hash of the source archive, hash of the build per platform, the version it builds on (parent), the ledger
   rules it can switch on. Its id is the hash of publisher and body; the name «0.57» is only a label, two
   publishers may both call something 0.57. Nothing in the network depends on one key.
2. REBUILD = anybody builds the source of a version on their own machine (reproducible build) and signs «I got exactly
   these hashes» (and, if they read the changes, «reviewed»). Also a signed «I got DIFFERENT hashes». No signer list,
   no admission, no leaving: whoever builds, signs; whoever stops, stops.
3. TRUST = every device keeps its OWN list of names it follows for updates (publishers and builders). It starts as a copy
   of the list that came with the version the device was installed from (like a Bitcoin user takes the builders of the
   release they downloaded); the user adds or removes names. `judge` turns version + rebuilds + list into what the app
   shows. Strangers can never make a version «recommended» and never block one: their identical rebuilds and their
   differences are shown as counts per network line (the Sybil rule of 12.12., `node._net_tag`), names only for own
   devices and contacts (owner 15.12. 09:56).
4. RULES = a version may carry new ledger rules (round reward, receipts ...). They lie dormant until the confirmers
   (with stake, `mesh/notary.py`) signal them: a rule is active from the epoch after the one in which confirmers with MORE
   THAN 2/3 of the stake signalled it. That is not a new number but the certificate rule itself: below 2/3 the confirmers
   who refuse hold more than 1/3 and no certificate under the new rule could form; asking for more than 2/3 would give a
   minority under 1/3 a veto. Once active, a rule stays. A group that wants it anyway publishes a version that ignores
   the signal: a split, and every user chooses a side by the version they run.

Copies (owner 17:39): a device that holds a checked version gives it to DIRECT neighbours for free from its own copy
(nobody in between pays anything); over relays the normal price per byte applies, the holder adds its own price (default
0). The giver decides: `gift` = everyone / contacts / own devices / off, `gift_price` = its own price per byte. Free copies
use only bandwidth the giver does not need itself; first copies go before repeats, per network LINE (`GiftQueue`):
a thousand keys behind one connection are one line, a repeated downloader waits behind every first copy.
Calculation of the overload attack: docs/UPDATE-OPEN.md section 5, tools/gift_sim.py.

Built into the node with 0.59 (owner 15.12.2026 18:23 «Ja, mach»): mesh/update.py keeps the versions, the follow list
and the notes, mesh/node.py carries them on the free control channel. Unit tests: tests/test_versions.py,
tests/test_open_update.py.
"""
from .crypto import canonical, verify

PLATFORMS = ("android", "android-unsigned", "windows", "linux", "linux-armv7", "source")
# android-unsigned = the APK before the app signature (task b278): Android forces one signing key per app id, so two
# publishers can never ship the same signed APK; what they CAN share byte for byte is the unsigned file, so that is what
# rebuilders compare for "android" when both sides name it.
GIFT_POLICIES = ("everyone", "contacts", "own", "off")


def _id(x) -> bool:
    return isinstance(x, str) and len(x) == 64


def _h(x) -> bool:
    return isinstance(x, str) and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


# ---------- 1. version (Publish) ----------
# A version IS the signed manifest of its publisher (mesh/update.py sign_manifest / open_manifest / version_of): one format
# on the wire, read by nodes up to 0.58 too. Here a version is the dict update.version_of() makes of it.

KNOWN_RULES = ()   # ledger rules THIS code carries and could switch on (none yet); a version lists them in "rules";
                   # the same names as the checks in balance.LATER_RULES (tests/test_rule_switch.py holds them equal)


def version_id(v: dict) -> str:
    return v["id"]


# ---------- 2. rebuild ----------

def rebuild_text(r: dict) -> bytes:
    return b"BYTE-rebuild|" + canonical({k: r[k] for k in ("version", "builder", "files", "reviewed", "t")})


def sign_rebuild(key, version: dict, got: dict, reviewed=False, t=0) -> dict:
    """got = {platform: sha256 this builder got itself}; must contain "source". The note says what was built, the
    verdict (same / different) everybody derives from it against the version."""
    r = {"version": version_id(version), "builder": key.id, "files": dict(got), "reviewed": bool(reviewed), "t": int(t)}
    r["sig"] = key.sign(rebuild_text(r))
    return r


def check_rebuild(r) -> bool:
    try:
        return (isinstance(r, dict) and _h(r["version"]) and _id(r["builder"]) and isinstance(r["files"], dict)
                and "source" in r["files"] and all(p in PLATFORMS and _h(h) for p, h in r["files"].items())
                and type(r["reviewed"]) is bool and type(r["t"]) is int and verify(r["builder"], rebuild_text(r), r["sig"]))
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def outcome(version: dict, r: dict, platform: str):
    """"same" / "different" for the platform this device installs, None if the builder did not build it. A different
    source archive is always «different» (the code itself is not what the publisher says)."""
    want = version["files"]
    if "source" not in want:   # a version without its source archive can not be rebuilt: nobody can confirm it
        return None
    if r["files"]["source"] != want["source"]["sha256"]:
        return "different"
    if platform == "android" and "android-unsigned" in want and "android-unsigned" in r["files"]:
        platform = "android-unsigned"   # the file before the app signature: same for every rebuilder, whatever key signs
    if platform not in r["files"] or platform not in want:
        return None
    return "same" if r["files"][platform] == want[platform]["sha256"] else "different"


# ---------- 3. what the device shows ----------

class Trust:
    """The device's own view: follow = names (account ids) it follows for updates (publishers and builders), own = own
    devices, contacts = accepted contacts, line = account id -> network line (node._net_tag of the link it came over, or
    the key itself where no line is known: then it counts like a line of its own)."""

    def __init__(self, follow=(), own=(), contacts=(), line=None):
        self.follow, self.own, self.contacts = set(follow), set(own), set(contacts)
        self.line = dict(line or {})

    def known(self, k) -> bool:
        return k in self.follow or k in self.own or k in self.contacts

    def line_of(self, k):
        return self.line.get(k) or ("k:" + k)


def judge(version: dict, rebuilds: list, me: Trust, platform: str) -> dict:
    """What the update card says. state:
    - "recommended": the publisher is followed (or an own device), at least one followed builder OTHER than the
      publisher got the same hashes, and nobody the device knows (followed, own, contact) got different ones;
    - "different": somebody the device knows got different hashes: shown red, «Install» needs an extra tap;
    - "check": followed publisher, but no followed builder has rebuilt it yet (or only strangers did);
    - "other": a publisher the device does not follow (shown under «Other versions in your network»).
    Strangers count per line, never by name and never towards «recommended»: a thousand fake keys on one line are one line,
    and differences reported only by strangers show as a number, they cannot turn a version red."""
    vid = version_id(version)
    pub = version["publisher"]
    same, diff = {"known": set(), "lines": set(), "reviewed": 0}, {"known": set(), "lines": set()}
    seen = set()
    for r in rebuilds:
        if not check_rebuild(r) or r["version"] != vid or r["builder"] in seen:
            continue
        seen.add(r["builder"])
        o = outcome(version, r, platform)
        if o is None:
            continue
        b = r["builder"]
        side = same if o == "same" else diff
        side["lines"].add(me.line_of(b))
        if me.known(b):
            side["known"].add(b)
            if o == "same" and r["reviewed"]:
                same["reviewed"] += 1
    followed = pub in me.follow or pub in me.own
    others_same = {b for b in same["known"] if b != pub and (b in me.follow or b in me.own)}
    if diff["known"]:
        state = "different"
    elif not followed:
        state = "other"
    elif others_same:
        state = "recommended"
    else:
        state = "check"
    named = me.own | me.contacts   # names shown in the app: own devices and contacts only
    return {"version": vid, "name": version["name"], "state": state, "followed": followed,
            "same_lines": len(same["lines"]), "different_lines": len(diff["lines"]),
            "same_known": sorted(same["known"]), "different_known": sorted(diff["known"]),
            "same_named": sorted(same["known"] & named), "different_named": sorted(diff["known"] & named),
            "reviewed_known": same["reviewed"]}


def descends(version: dict, ancestor_id: str, by_id: dict) -> bool:
    """True if `version` builds on the version `ancestor_id` (parent chain over the versions this device knows)."""
    seen, v = set(), version
    while v and v.get("parent") and v["parent"] not in seen:
        if v["parent"] == ancestor_id:
            return True
        seen.add(v["parent"])
        v = by_id.get(v["parent"])
    return False


# ---------- copies to neighbours (free, the giver decides) ----------

def may_gift(cfg: dict, peer: str, own=(), contacts=()):
    """What this device asks of a DIRECT neighbour for pieces of a checked version: 0 (free), its own price per byte
    in hundredths of a BYTE (cfg gift_price, paid straight to the giver, nobody in between), or None (does not give).
    cfg gift: everyone (default) / contacts / own / off. Own devices always get it for nothing."""
    if peer in own:
        return 0
    pol = cfg.get("gift", "everyone")
    if pol == "off" or (pol == "own") or (pol == "contacts" and peer not in contacts):
        return None
    return max(0, int(cfg.get("gift_price", 0)))


class GiftQueue:
    """Which waiting request the giver serves next. Three plain rules, in this order, no limit and no period:
    1. a piece this LINE has not had from me yet goes before a piece it already had (a repeated download waits behind
       every first copy, a thousand keys on one connection are one line);
    2. a higher offered price per byte goes first (cfg gift_price is the giver's floor; a requester may offer more when
       it is in a hurry): idle bandwidth is free, contested bandwidth goes to who pays for it, and the giver earns;
    3. first come, first served by the moment the line first asked me (a flood of new lines queues BEHIND whoever came
       before it, it cannot push in front).
    Idle bandwidth is never wasted: if only a repeater asks, it gets it."""

    def __init__(self):
        self.had = {}      # line -> set of pieces given to that line
        self.first = {}    # line -> number of its first request
        self.waiting = []  # [arrival, line, key, piece, price]
        self.n = 0

    def ask(self, line, key, piece, price=0):
        self.n += 1
        self.first.setdefault(line, self.n)
        self.waiting.append([self.n, line, key, piece, int(price)])

    def drop(self, key):
        self.waiting = [w for w in self.waiting if w[2] != key]

    def _rank(self, w):
        return (w[3] in self.had.get(w[1], ()), -w[4], self.first[w[1]], w[0])

    def next(self, skip=None):
        """(line, key, piece) to serve now, or None. skip(key) = True leaves a request waiting (its link is busy)."""
        free = [w for w in self.waiting if not (skip and skip(w[2]))]
        if not free:
            return None
        w = min(free, key=self._rank)
        self.waiting.remove(w)
        return w[1], w[2], w[3]

    def gave(self, line, piece):
        self.had.setdefault(line, set()).add(piece)


# ---------- 4. rules switched on by the confirmers ----------

def signal_text(s: dict) -> bytes:
    return b"BYTE-signal|" + canonical({k: s[k] for k in ("network", "epoch", "notary", "rules")})


def sign_signal(key, network: str, epoch: int, rules) -> dict:
    """A confirmer says «my software carries these rules and I am ready to apply them». It travels with its checkpoint
    vote (free control message). A confirmer signals only what the version it runs contains."""
    s = {"network": network, "epoch": int(epoch), "notary": key.id, "rules": sorted(set(rules))}
    s["sig"] = key.sign(signal_text(s))
    return s


def check_signal(s, committee) -> bool:
    try:
        return (isinstance(s, dict) and s["network"] == committee.network and s["epoch"] == committee.epoch
                and s["notary"] in committee.weights and isinstance(s["rules"], list)
                and all(isinstance(r, str) and 0 < len(r) <= 40 for r in s["rules"])
                and verify(s["notary"], signal_text(s), s["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


def support(signals: list, committee) -> dict:
    """rule -> weight of the committee confirmers that signalled it in this epoch (each confirmer counts once)."""
    by = {}
    for s in signals:
        if check_signal(s, committee):
            by[s["notary"]] = s["rules"]   # the last signal of a confirmer in the epoch counts
    w = {}
    for n, rules in by.items():
        for r in rules:
            w[r] = w.get(r, 0) + committee.weights[n]
    return w


def active_rules(active: dict, signals: list, committee, known=()) -> dict:
    """active = {rule: first epoch it applies}. Adds every rule this device KNOWS (it is in the version it runs) whose
    support in committee.epoch reached the certificate threshold (> 2/3 of the stake): it applies from the next epoch.
    A rule the device does not know can never switch on here: a device that did not install it stays on the old rules
    (the split is visible, never forced). Active rules stay active."""
    out = dict(active)
    if not committee.active:
        return out
    for r, w in support(signals, committee).items():
        if r in known and r not in out and w >= committee.threshold:
            out[r] = committee.epoch + 1
    return out
