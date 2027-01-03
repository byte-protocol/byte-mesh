"""BYTE Names: readable names like `myname.byte` that belong to a wallet (account key), not to a device.

Two name spaces share the records, the fee rules and the gossip (nothing is built twice):
- domains `myname.byte` (sites, services, content) and
- nicknames `@hanspeter` for a person (owner 12.12.2026): a free-chosen handle that points to the wallet (and the devices)
  of its owner, so friends search «Hans-Peter» and find one, and a company writes «questions: @support-acme». No real name
  is needed: the handle is any word, it only points to an address. Nicknames are stored as `@label`, never collide with a
  domain of the same word, have their own reserved words, and pay the same fee (mesh/nameprice.py: relay days by length,
  short ones cost more) to the rule account, which pays it out again with the next round's reward (owner 16.12.2026
  15:07, task 0e32; 85c1 burned it); renewal like a domain.
- Free names (owner 15.12.2026 16:53): every wallet gets one random handle for free («@glen482913», derived from its key
  like the anonymous node name, `free_names`); only a name of one's own choice costs the fee. The form word + 6 digits is
  kept for these free names: nobody else can claim another wallet's free name. The free name never expires.
- Price and term (owner 16.12.2026 15:33, task 003e): a name of one's own choice (registering AND changing) costs the
  average daily wage of one verified relay place from the round reward of the day before, times 1 (6 and more
  characters), 30 (4-5) or 365 (1-3): the same for everybody, computed by every node from its own reward receipts
  (`Names.price_at`, mesh/nameprice.py). A paid name is valid ONE YEAR from its last payment; a renewal costs the price
  valid on that day and starts the year again; after the year and the grace period the name is free for everybody. No
  cap per wallet, no price ladder, no total (the 0.5x limits MAX_NAMES / MAX_NICKS / MAX_NAMES_TOTAL / MAX_YEARS and the
  «every held name raises the next price» ladder are gone: owner 15.12.2026 17:15, never caps or special tiers).
- Commit-reveal (like ENS, same decision): a confirmer or relay that sees a claim in the clear must not be able to take
  the name first. The owner first gets a COMMIT certified (slot «nm:#<hash>:», hash = sha(name, salt, owner), no name
  in it, no money), then reveals with the claim that carries `commit` and `salt`; confirmers vote for a paid claim only
  when its commit was certified in an EARLIER epoch (and not more than COMMIT_EPOCHS ago). Whoever sees the reveal can
  only make a younger commit, which never passes against it. Free names need no commit (nobody else can take them).

No central registry. A name is the sum of signed records of its owner (claim, renew, set, transfer); every node folds
the records it has seen into the same state by fixed rules (`Names.state`). A claim and a renewal carry a fee receipt of
the BYTE ledger to the rule account (reward.RULE_ACCOUNT, no key: the fee joins the next round's reward, 15:07), so squatting and mass registration cost something, and names
lapse when not renewed. Records are public data, spread by gossip, checked by everybody; a forged or replayed record
is dropped. See docs/NAMES.md (byte repo) for the concept and the stated limits.

Confirmed names (owner 14.12.2026, task e220): like an online payment, a name record counts for sure only with a
certificate of the confirmers with a stake (mesh/notary.py). Every new record names the record it follows (`prev`, the
head of the name's chain); the slot «nm:<name>:<prev>» gets at most one certified record, so two claims of the same name in
two parts of a split network can never both win. A record without a certificate is PROVISIONAL: it works on top of the
certified state (offline, among the devices that heard it) and the app says so; when it meets a certified record of the
same slot it loses. A certified name works offline from the cache. The fee is due only with the certificate: a new claim
or renewal carries no fee receipt; the owner's node first gets the slot certified (a reservation, no money moves), then
pays the fee with the reference «namefee:<record id>», and the confirmers vote for that fee only while they voted the slot
for this very record. A provisional record that loses never paid anything, so nothing has to be refunded (a refund would
need a key of the payee in every node, and the rule account has none). A reservation whose fee does not come within FEE_EPOCHS opens the slot again.
Records of the older form (fee inside the record, no `prev`) still fold as before while a name has no certified record.
"""
import json
import os
import re
import threading
import time

from . import anonname, nameprice, notary, reward
from .crypto import canonical, random_bytes, sha, verify

# Genesis account: holds the whole test supply at the start (see testnet.py). Not the payee of name fees any more.
GENESIS_ACCOUNT = "077762a6190d1c8b78a33b4c6e5a3d3db4c3bc05912a290d0e803ea95af1e2df"
# Payee of every name fee: the rule account without a key (owner 15.12.2026 16:53 «Ja»): the fee goes to nobody, into the
# fair-launch pot from which the round reward pays the relays (mesh/reward.py). Part of the protocol: confirmers vote only
# for a fee to this account, and the receipt is signed by the payer, so it can be traced in the ledger and the explorer.
FEE_TO = reward.RULE_ACCOUNT
# Payee until 15.12.2026 (decision 11.12. 00:53, lifted): the "BYTE Team" profile. Fees already paid there stay valid
# (names bought before keep working), no new fee may go there.
TEAM_ACCOUNT = "eb84c243dd1e5155870f6ee82a873b7f4f57eeeeb6953de0ec95bcf75186db73"
FEE_PAYEES = (FEE_TO, TEAM_ACCOUNT)
DAY = 86400
YEAR = 365 * DAY                  # a paid name is valid one year from its last payment (owner 16.12.2026 15:33)
NEVER = 1 << 40                   # «expiry» of a free name: it never lapses (the year 36812)
GRACE = 30 * DAY                  # after expiry only the owner may renew
WINDOW = 600                      # clock tolerance; a record older than this on arrival is ordered by arrival time
MIN_LEN, MAX_LEN = 1, 32          # 1-3 characters cost a year of relay wage (nameprice.days), so they exist
NICK = "@"                        # prefix of the nickname space in the record's name field: "@hanspeter". ONE handle per wallet
                                  # (owner 1.1.2027 16:38): a rename gives the old one up (record op «give»); web names (word.byte) have no limit
COMMIT = "#"                      # prefix of a commit's «name»: "#<64 hex>" = sha(name, salt, owner), the name stays hidden
COMMIT_EPOCHS = 144               # a certified commit may be revealed for a day (epochs); older ones are forgotten
MAX_SUB = 20                      # entries (subdomains) per name
MAX_TARGETS = 4
MAX_RECS_PER_NAME = 60
MAX_RECS_PER_SIGNER = 8        # uncertified records of one key per name (security audit 6373): a flood needs many funded keys
TLD = "byte"
# app: a hosted program (mesh/programs), value = its pid; stream: a live channel (mesh/livestream), value = «<device>/<channel>»
KINDS = ("service", "node", "content", "wallet", "name", "app", "stream")
SITE_KINDS = ("content", "app", "service")    # what a name may show as a web site at word.byte
MOUNT_KINDS = SITE_KINDS + ("stream",)        # what a path below a name may show: name.byte/<folder>, /app/<p>, /live/<c>
# Path mounts (owner 16.12.2026, «like the web»): entry keys «<folder>» (another site), «app/<prog>» (a program),
# «live/<channel>» (a live channel). The first segments app/ and live/ are reserved for those two kinds; id.byte is
# the automatic short address of an identity (mesh/identity.py) and can never be a bought name.
APP_DIR, LIVE_DIR = "app", "live"
MAX_PATH_DEPTH = 4                            # segments of a folder key (blog/2026/winter)
_CHANNEL = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")    # = livestream.CHANNEL
NICK_KINDS = ("wallet", "node") + SITE_KINDS  # ONE name (owner 15.12.2026): @word for contacts and word.byte for the own site
RESERVED = {"byte", "bytes", "search", "genesis", "wallet", "wallets", "node", "nodes", "relay", "share", "publish",
            "republish", "names", "name", "www", "app", "admin", "root", "system", "network", "mesh", "home", "help",
            "support", "official", "bank", "pay", "payment", "coin", "coins", "burn", "test", "localhost", "local",
            "exit", "vault", "account", "settings", "login", "register", "update", "download", "news", "mail", "live", "id"}
# words nobody may take as a handle: they read like the network, a role or «everyone» (imitation of officials)
RESERVED_NICK = RESERVED | {"team", "byte-team", "byteteam", "staff", "moderator", "mod", "mods", "security", "bot", "bots",
                            "everyone", "all", "here", "anonymous", "anon", "unknown", "nobody", "someone", "me", "you",
                            "owner", "founder", "dev", "devs", "developer", "developers", "verified", "service", "info",
                            "contact", "noreply", "no-reply", "abuse", "police", "government", "official-byte", "byte-official"}
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_HEX = re.compile(r"^[0-9a-f]+$")
# single characters first, then the digraphs they may form: «c1oud» -> «cloud» -> «doud» like «cloud» (audit dc24: the
# digraph rules ran first, so «c1oud» and «cloud» had different skeletons and a look-alike slipped past same_word)
_SKELETON = (("0", "o"), ("1", "l"), ("i", "l"), ("5", "s"), ("-", ""), ("rn", "m"), ("vv", "w"), ("cl", "d"))


_PRIO = {"claim": 0, "renew": 1, "set": 2, "transfer": 3, "give": 4}     # records of the same second: claim first, a give of the same name last (a node gives its free name up right after it took it)
SLOT = "nm:"                      # vote slot of a record: «nm:<name>:<prev>», one certified record per slot
FEE_REF = "namefee:"              # reference of the fee receipt: «namefee:<record id>»
FEE_EPOCHS = 3                    # a certified reservation waits at most 3 epochs (30 minutes) for its fee
FREE_TRIES = 4                    # free names a wallet may take (the next one if another wallet's free name came first)
_FREE = re.compile(r"^(%s)[0-9]{6}$" % "|".join(w.lower() for w in anonname.WORDS))


def free_names(owner: str) -> list:
    """The free handles of a wallet, in order: «@<word><6 digits>» from its key, like the anonymous node name «Glen15».
    Taking the first that is free costs nothing; another wallet can never claim them."""
    out = []
    for i in range(FREE_TRIES):
        h = sha(b"BYTE-free-name", str(owner).encode(), bytes([i])).hex()
        out.append(f"{NICK}{anonname.WORDS[int(h[:4], 16) % len(anonname.WORDS)].lower()}{int(h[4:16], 16) % 10 ** 6:06d}")
    return out


_DEVICE = re.compile(r"^byte(%s)[0-9a-f]{2}$" % "|".join(w.lower() for w in anonname.WORDS))


def device_like(text) -> bool:
    """Does what somebody typed read like an anonymous device name («BYTE-Brook2E», «Bytebrook 2e»)? That is no contact
    name: devices are not found by it (anonymity), the app says so instead of «nothing found»."""
    return bool(_DEVICE.match(re.sub(r"[^a-z0-9]", "", str(text or "").lower())))


def free_form(name) -> bool:
    """Is it of the form kept for free names (word + 6 digits)?"""
    return isinstance(name, str) and bool(_FREE.match(label(name)))


def free_like(name) -> bool:
    """Does it read like a free name (look-alikes too: «glen4829l3», «glen-482913»)? Such a name only its wallet may claim,
    and only the exact form, else a script could block other wallets' free names with look-alikes."""
    if not isinstance(name, str):
        return False
    if _FREE_SKEL is None:
        _init_free_skel()
    return bool(_FREE_SKEL.match(skeleton(label(name))))


_FREE_SKEL = None


def _init_free_skel():
    global _FREE_SKEL
    words = sorted({skeleton(w.lower()) for w in anonname.WORDS}, key=len, reverse=True)
    _FREE_SKEL = re.compile(r"^(%s)[2346789ols]{6}$" % "|".join(re.escape(w) for w in words))


def is_free(r) -> bool:
    """A record about the owner's own free name: claim and renewal cost nothing."""
    return is_nick(r.get("name")) and free_form(r["name"]) and r["name"] in free_names(r.get("owner"))
MAX_BUNDLES = 4000                # uncertified commits kept; certified records have NO total (owner 15.12. 17:15: no caps;
                                  # a free random name per device would have stopped certifying names at the 4000th device)


def slot_of(r) -> str:
    return f"{SLOT}{r['name']}:{r.get('prev', '')}"


def commitment(r) -> str:
    return sha(b"BYTE-name", canonical(r)).hex()


def chained(r) -> bool:
    """A record of the confirmed form: it names the record it follows (empty for the first claim of a name)."""
    return "prev" in r


def needs_fee(r) -> bool:
    """Claim and renewal of the confirmed form: the fee is paid with the certificate, not inside the record. A chained
    record owes the fee whatever it carries: an embedded receipt is never checked against a ledger there (audit dc24: a
    self-signed «fee» inside a chained claim made needs_fee False, so the claim was certified without commit and without
    money). Only the older, unchained form pays inside the record."""
    return r["op"] in ("claim", "renew") and not is_free(r) and (chained(r) or not r.get("fee"))


def is_commit(r) -> bool:
    """A commit record: op «commit», name «#<hash>»; the first step of a paid claim (commit-reveal)."""
    return isinstance(r, dict) and r.get("op") == "commit"


def commit_hash(name: str, salt: str, owner: str) -> str:
    """The hash a commit carries: sha(name, salt, owner). Without the salt nobody can tell which name is meant; with the
    owner inside, nobody can reveal another wallet's commit as their own."""
    return sha(b"BYTE-name-commit", str(name).encode(), str(salt).encode(), str(owner).encode()).hex()


def needs_commit(r) -> bool:
    """A paid claim of the confirmed form must follow a certified commit (free names and the older form need none)."""
    return r.get("op") == "claim" and chained(r) and needs_fee(r)


def new_salt() -> str:
    return random_bytes(16).hex()


def make_cert(r, votes, committee):
    """The certificate of a name record {epoch, votes} from valid votes, or None while their weight is at or below 2/3."""
    s, c = slot_of(r), commitment(r)
    good = {}
    for v in votes:
        if v and notary.check_vote(v, committee, s, c):
            good[v["notary"]] = v
    if not committee.active or committee.weight(good) < committee.threshold:
        return None
    return {"epoch": committee.epoch, "votes": sorted(good.values(), key=lambda v: v["notary"])}


def check_cert(cert, r, committee_fn) -> bool:
    if not isinstance(cert, dict) or type(cert.get("epoch")) is not int or not isinstance(cert.get("votes"), list):
        return False
    com = committee_fn(cert["epoch"])
    s, c = slot_of(r), commitment(r)
    good = {v["notary"] for v in cert["votes"][:4096] if isinstance(v, dict) and notary.check_vote(v, com, s, c)}
    return com.active and com.weight(good) >= com.threshold


def is_nick(name) -> bool:
    """True for a record name of the nickname space ("@hanspeter")."""
    return isinstance(name, str) and name.startswith(NICK)


def label(name: str) -> str:
    """The word without the space marker: "@hanspeter" -> "hanspeter", "shop" -> "shop"."""
    return name[len(NICK):] if is_nick(name) else name


def display(name: str) -> str:
    """How the app writes it: "@hanspeter" stays, a domain gets ".byte"."""
    return name if is_nick(name) else name + "." + TLD


def price_seconds(name: str) -> int:
    """Seconds of one relay place's wage a name costs by its length (10^5 for 6+ characters, 10^6 for 4-5, 10^7 for 1-3;
    owner 1.1.2027 15:53), the same for domains and nicknames (mesh/nameprice.py)."""
    return nameprice.seconds(label(name))


def price_days(name: str) -> float:
    """Relay days a name costs (owner 16.12.2026 15:33): 1 for 6 and more characters, 30 for 4-5, 365 for 1-3, the same
    for domains and nicknames (mesh/nameprice.py). The BYTE amount follows from the daily wage of a relay place
    (Names.price_at)."""
    return nameprice.days(label(name))


def normalize_nick(text: str) -> str:
    """What a person types or says («Hans-Peter», «@HansPeter», «hans peter») -> the label to look for: lower case, letters,
    digits and hyphens only (spaces become hyphens, nothing else survives)."""
    t = (text or "").strip().lower()
    if t.startswith(NICK):
        t = t[1:]
    t = re.sub(r"\s+", "-", t)
    t = re.sub(r"[^a-z0-9-]", "", t)
    return re.sub(r"-{2,}", "-", t).strip("-")


def same_word(a: str, b: str) -> bool:
    """One name for everything (15.12.2026): @word and word.byte are the same word, and so are their look-alikes."""
    return skeleton(label(a)) == skeleton(label(b))


def skeleton(name: str) -> str:
    """Look-alike form: names with the same skeleton are treated as one name (I/l/1, O/0, rn/m, vv/w, hyphens)."""
    s = name
    for a, b in _SKELETON:
        s = s.replace(a, b)
    return s


def check_label(x: str):
    if not _LABEL.match(x or ""):
        return "Only a-z, 0-9 and a hyphen inside; no other characters"
    if "--" in x:
        return "Two hyphens in a row are not allowed (this also blocks punycode)"
    return None


def check_name(name: str):
    """None if the name may be claimed, else the reason in plain words. "@label" is a nickname, anything else a domain."""
    if not isinstance(name, str) or name != name.lower():
        return "Use lower case letters"
    nick = is_nick(name)
    word = label(name)
    if not word.isascii():
        return "Only plain letters a-z and digits (look-alike characters are not allowed)"
    if len(word) < MIN_LEN:
        return f"At least {MIN_LEN} character{'s' if MIN_LEN != 1 else ''}"
    if len(word) > MAX_LEN:
        return f"At most {MAX_LEN} characters"
    r = check_label(word)
    if r:
        return r
    if word in (RESERVED_NICK if nick else RESERVED):
        return "This name is reserved"
    if len(word) >= 8 and _HEX.match(word) and not _FREE.match(word):
        return "Names that look like a node key are not allowed"
    return None


def split(text: str):
    """'blog.myname.byte/shop/a.html' -> ('blog.myname.byte', ['shop', 'a.html']): the host part and the path segments
    (empty segments, «.» and «..» dropped)."""
    t = (text or "").strip()
    for p in ("byte://", "http://", "https://"):
        if t.lower().startswith(p):
            t = t[len(p):]
    host, _, path = t.partition("/")
    path = path.split("?")[0].split("#")[0]
    return host, [x for x in path.split("/") if x and x not in (".", "..")]


def parse(text: str):
    """'blog.myname.byte' -> ('myname', 'blog'); 'myname' or 'myname.byte' -> ('myname', ''); '@hanspeter' -> ('@hanspeter', '').
    None if not a name form."""
    t = (text or "").strip().lower().rstrip("/")
    if t.startswith(NICK):
        return (NICK + normalize_nick(t), "") if normalize_nick(t) else None
    for p in ("byte://", "http://", "https://"):
        if t.startswith(p):
            t = t[len(p):]
    t = t.split("/")[0]
    labels = t.split(".")
    if labels[-1] == TLD:
        labels = labels[:-1]
    if not labels or len(labels) > 4 or not all(labels):
        return None
    name, sub = labels[-1], ".".join(labels[:-1])
    return name, sub


def target_ok(t):
    try:
        k, v = t["kind"], t["value"]
    except (KeyError, TypeError):
        return False
    if k not in KINDS or not isinstance(v, str) or not 1 <= len(v) <= 200:
        return False
    if k in ("node", "wallet"):
        return len(v) == 64 and bool(_HEX.match(v))
    if k in ("content", "app"):
        return 16 <= len(v) <= 64 and bool(_HEX.match(v))
    if k == "name":
        p = parse(v)
        return bool(p) and check_name(p[0]) is None
    if k == "stream":   # «<device id>/<channel>»: the device that publishes the channel and the channel's name
        dev, _, ch = v.partition("/")
        return len(dev) == 64 and bool(_HEX.match(dev)) and bool(_CHANNEL.match(ch))
    return v.endswith("." + TLD) and all(check_label(x) is None for x in v[:-5].split("."))   # service: SERVICE.NODE.byte


def path_key(key):
    """The kinds a path entry key allows: «app/<label>» -> ("app",), «live/<channel>» -> ("stream",), «<folder>[/<more>]» ->
    the site kinds; None if the key is no path key (a sub level «blog» is a folder key too: blog.name.byte = name.byte/blog)."""
    if not isinstance(key, str) or not key or key.startswith("/") or key.endswith("/"):
        return None
    seg = key.split("/")
    if seg[0] == APP_DIR:
        return ("app",) if len(seg) == 2 and check_label(seg[1]) is None else None
    if seg[0] == LIVE_DIR:
        return ("stream",) if len(seg) == 2 and _CHANNEL.match(seg[1]) else None
    if seg[0] == "id" or len(seg) > MAX_PATH_DEPTH or any(check_label(x) for x in seg):
        return None
    return SITE_KINDS


def mount_ok(key, targets):
    """One path entry: exactly the kinds its key allows, one shown thing (a site, a program or a channel)."""
    kinds = path_key(key)
    return (kinds is not None and isinstance(targets, list) and len(targets) == 1 and target_ok(targets[0])
            and targets[0]["kind"] in kinds)


def nick_entries_ok(entries):
    """A name points to a person: the apex entry holds wallet and node targets and at most one web site (content, app or
    service) that opens at word.byte. Below it path mounts (16.12.2026): word.byte/<folder>, /app/<prog>, /live/<channel>,
    each one target. No aliases."""
    if not isinstance(entries, dict) or "" not in entries or len(entries) > MAX_SUB:
        return False
    tg = entries[""]
    if not (isinstance(tg, list) and 1 <= len(tg) <= MAX_TARGETS and all(target_ok(t) and t["kind"] in NICK_KINDS for t in tg)
            and sum(t["kind"] in SITE_KINDS for t in tg) <= 1):
        return False
    return all(mount_ok(k, v) for k, v in entries.items() if k != "")


def site_of(entries) -> list:
    """The web site targets of a name's apex entry ([] if it shows no site)."""
    return [t for t in (entries or {}).get("", []) if isinstance(t, dict) and t.get("kind") in SITE_KINDS]


def entries_ok(entries):
    if not isinstance(entries, dict) or not entries or len(entries) > MAX_SUB:
        return False
    for sub, targets in entries.items():
        if "/" in str(sub) or str(sub) in (APP_DIR, LIVE_DIR):   # a path mount (name.byte/app/shop, /live/gps, /blog/2026)
            if not mount_ok(sub, targets):
                return False
            continue
        if sub not in ("", "*") and not all(check_label(x) is None for x in str(sub).split(".")):
            return False
        if not isinstance(targets, list) or not 1 <= len(targets) <= MAX_TARGETS or not all(target_ok(t) for t in targets):
            return False
    return True


def _body(r):
    return {k: v for k, v in r.items() if k != "sig"}


def rec_id(r) -> str:
    return sha(canonical(r)).hex()[:24]


def sign_record(account, op, name, **kw) -> dict:
    """account: SigningKey of the wallet. Fields by op: claim {commit, salt | fee}, renew {fee (older form)}, set {seq,
    entries}, transfer {to}, commit {} (name = «#<hash>»). A claim or renewal is valid one year from its payment."""
    r = dict(op=op, name=name, owner=account.id, t=int(kw.pop("t", None) or time.time()), **kw)
    r["sig"] = account.sign(b"BYTE-name|" + canonical(_body(r)))
    return r


def _fee_text(q):
    from .balance import receipt_text
    return receipt_text(q)


class Names:
    """All name records this node knows, plus the fold into the current state of each name."""

    def __init__(self, path, network_fn, ledger_check=None, clock=time.time, committee_fn=None, cover_fn=None,
                 wage_fn=None, round_fn=None, places_fn=None):
        """committee_fn(epoch) -> notary.Committee (the ledger's confirmers); cover_fn(account) -> balance in units (a
        provisional claim without fee must at least be covered, so free keys cannot flood the network with claims);
        wage_fn(r0, r1) -> (units the rule paid to relay places in rounds r0..r1-1, distinct accounts paid), from the
        node's own reward receipts (the price, mesh/nameprice.py); round_fn(t) -> round number at unix time t;
        places_fn(r) -> how many verified relay places the network has at round r, the denominator of the expected wage
        while the receipts name nobody (day 0, task b07f; None = the whole pot, as before 1.1.2027)."""
        self.path, self.network_fn, self.ledger_check, self.clock = path, network_fn, ledger_check, clock
        self.committee_fn, self.cover_fn = committee_fn, cover_fn
        self.wage_fn, self.round_fn, self.places_fn = wage_fn, round_fn or reward.round_of, places_fn
        self.lock = threading.RLock()
        self.recs = {}        # name -> {record id: {"r": record, "seen": time}}
        self.fees = {}        # fee receipt id -> record id (a receipt pays for one record only)
        self.certs = {}       # name -> {record id: {"record", "cert", "fee", "fee_cert"}} (the certificate hangs on the record)
        self.voted = {}       # as a confirmer: slot -> {"rid", "epoch", "fee", "paid"} (one record per slot)
        self.commits = {}     # hash -> {"record", "cert" | None, "seen"}: commits of paid claims (commit-reveal)
        self.mine = {}        # my own commits: hash -> {"name", "salt", "owner", "t"} (the salt is the secret of the reveal)
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            for x in data.get("recs", []):
                self._put(x["r"], x["seen"])
            for b in data.get("certs", []):
                self.certs.setdefault(b["record"]["name"], {})[rec_id(b["record"])] = b
            self.voted = data.get("voted", {})
            self.commits = data.get("commits", {})
            self.mine = data.get("mine", {})

    def _save(self):
        if not self.path:
            return
        with self.lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"recs": [x for d in self.recs.values() for x in d.values()],
                           "certs": [b for d in self.certs.values() for b in d.values()], "voted": self.voted,
                           "commits": self.commits, "mine": self.mine}, f)
            os.replace(tmp, self.path)

    # ---------- the price (owner 16.12.2026 15:33, mesh/nameprice.py) ----------
    def price_at(self, name, r_ref) -> dict:
        """What a name of one's own choice costs with reference round r_ref: seconds of wage by length (10^5 / 10^6 / 10^7,
        owner 1.1.2027 15:53) x the wage per second of one verified relay place from this node's own reward receipts
        (deterministic for every node with the same receipts; on day 0 the expected wage, pot / verified places).
        {price, seconds, days, days_text, wage, places, rounds, known, basis}."""
        return nameprice.price(label(name), r_ref, self.wage_fn, self.places_fn)

    def ref_round(self, r, b=None) -> int:
        """The reference round of a record's fee: the round of its certificate's epoch (confirmed form; the fee is paid
        after the certificate and every node sees the same epoch), else the round of the record's own time (older form)."""
        if b is not None and isinstance(b.get("cert"), dict) and type(b["cert"].get("epoch")) is int:
            return self.round_fn(b["cert"]["epoch"] * notary.EPOCH_S)
        return self.round_fn(r.get("t", 0) or self.clock())

    def fee_due(self, r, b=None) -> int:
        """The fee a claim or renewal owes, in units: 0 for the owner's free name, else the price at its reference round."""
        if r["op"] not in ("claim", "renew") or is_free(r):
            return 0
        return self.price_at(r["name"], self.ref_round(r, b))["price"]

    def price_now(self, name) -> dict:
        """The price the app shows before a claim or renewal: the price with the current round as reference (the same
        reference day the certificate of a claim made now will have, except around the day's boundary)."""
        return self.price_at(name, self.round_fn(self.clock()))

    # ---------- commit-reveal (owner 16.12.2026 15:33, like ENS) ----------
    def commit_record(self, account, name, salt=None, t=None) -> dict:
        """My commit for a paid claim: the record «#<hash>» signed by the wallet; the salt stays here (`mine`) until the
        reveal. Returns the record (its hash is the commit's name without «#»)."""
        salt = salt or new_salt()
        h = commit_hash(name, salt, account.id)
        r = sign_record(account, "commit", COMMIT + h, prev="", t=t)
        with self.lock:
            self.mine[h] = {"name": name, "salt": salt, "owner": account.id, "t": r["t"]}
            self._put_commit(r, int(self.clock()))
            self._save()
        return r

    def my_commit(self, name, owner):
        """My open commit for this name: (hash, {name, salt, owner, t}) or None."""
        with self.lock:
            for h, m in self.mine.items():
                if m["name"] == name and m["owner"] == owner:
                    return h, m
        return None

    def forget_commit(self, h):
        with self.lock:
            if self.mine.pop(h, None) is not None:
                self._save()

    def commit_bundle(self, h):
        """The certified commit {record, cert} for hash h, or None while it is not certified."""
        with self.lock:
            c = self.commits.get(h)
            return {"record": c["record"], "cert": c["cert"]} if c and c.get("cert") else None

    def commit_ready(self, h, now_epoch) -> bool:
        """May the commit be revealed now: certified in an EARLIER epoch (so a copycat who saw the reveal is always
        younger) and not older than COMMIT_EPOCHS."""
        b = self.commit_bundle(h)
        return bool(b) and b["cert"]["epoch"] < now_epoch <= b["cert"]["epoch"] + COMMIT_EPOCHS

    def reveal_ok(self, r, now_epoch) -> bool:
        """Does this paid claim follow a certified commit of its own (hash = sha(name, salt, owner)) that is ready?"""
        try:
            h = r["commit"]
            return (isinstance(h, str) and isinstance(r.get("salt"), str) and commit_hash(r["name"], r["salt"], r["owner"]) == h
                    and self.commit_ready(h, now_epoch))
        except (KeyError, TypeError):
            return False

    def _put_commit(self, r, seen) -> bool:
        h = r["name"][len(COMMIT):]
        if h in self.commits:
            return False
        self.commits[h] = {"record": r, "cert": None, "seen": seen}
        if len(self.commits) > MAX_BUNDLES:   # the oldest go first (arrival order); a certified commit lives COMMIT_EPOCHS
            for k in list(self.commits)[:len(self.commits) - MAX_BUNDLES]:
                del self.commits[k]
        return True

    def _check_commit(self, r):
        try:
            h = r["name"]
            if not (isinstance(h, str) and h.startswith(COMMIT) and len(h) == 65 and _HEX.match(h[1:])) or r.get("prev") != "":
                return "format"
            if not isinstance(r["t"], int) or not verify(r["owner"], b"BYTE-name|" + canonical(_body(r)), r["sig"]):
                return "signature"
        except (KeyError, TypeError, AttributeError):
            return "format"
        return None

    def prune_commits(self, now_epoch):
        """Forget commits whose time to reveal is over (certified more than COMMIT_EPOCHS ago, or never certified for as
        long); my own salts of those go too."""
        with self.lock:
            gone = [h for h, c in self.commits.items()
                    if (c.get("cert") and c["cert"]["epoch"] + COMMIT_EPOCHS < now_epoch)
                    or (not c.get("cert") and notary.epoch_of(c["seen"]) + COMMIT_EPOCHS < now_epoch)]
            for h in gone:
                del self.commits[h]
                self.mine.pop(h, None)
            if gone:
                self._save()
        return len(gone)

    # ---------- checking records ----------
    def _fee_valid(self, r, check_ledger=True):
        q = r.get("fee")
        try:
            if q["from"] != r["owner"] or q["to"] not in FEE_PAYEES or q["network"] != self.network_fn():
                return False
            if not isinstance(q["amount"], int) or q["amount"] <= 0:
                return False
            if self.wage_fn is not None and q["amount"] < self.fee_due(r):
                return False   # a third party without reward receipts (verify_proof) checks the receipt, not the price
            if not verify(q["from"], _fee_text(q), q["sig"]):
                return False
        except (KeyError, TypeError):
            return False
        return self.ledger_check(q) if (check_ledger and self.ledger_check) else True

    def check(self, r, check_ledger=True):
        """None if the record is well-formed and correctly signed, else the reason."""
        try:
            if is_commit(r):
                return self._check_commit(r)
            if r["op"] not in ("claim", "renew", "set", "transfer", "give") or not isinstance(r["t"], int):
                return "format"
            if check_name(r["name"]):
                return "name"
            if r["op"] == "claim" and free_like(r["name"]) and not is_free(r):
                return "name"   # another wallet's free name (or one that is nobody's) cannot be claimed
            if chained(r) and not (isinstance(r["prev"], str) and (r["prev"] == "" or (len(r["prev"]) == 24 and _HEX.match(r["prev"])))):
                return "prev"
            if not verify(r["owner"], b"BYTE-name|" + canonical(_body(r)), r["sig"]):
                return "signature"
            if r["op"] in ("claim", "renew"):
                if "years" in r and r["years"] != 1:
                    return "years"   # one year from the payment, always (owner 16.12.2026 15:33); older records said 1
                if chained(r):
                    if r.get("fee") is not None:
                        return "fee"   # the confirmed form pays only with its certificate: an embedded receipt would never meet a ledger (audit dc24)
                elif r.get("fee") is None and not is_free(r):
                    return "fee"   # the older form carries its fee
                if r.get("fee") is not None and not self._fee_valid(r, check_ledger):
                    return "fee"
                if needs_commit(r) and not (isinstance(r.get("commit"), str) and len(r["commit"]) == 64 and _HEX.match(r["commit"])
                                            and isinstance(r.get("salt"), str) and 8 <= len(r["salt"]) <= 64 and _HEX.match(r["salt"])):
                    return "commit"   # a paid claim reveals a commit: hash and salt
            elif r["op"] == "set":
                if not isinstance(r["seq"], int) or not (nick_entries_ok if is_nick(r["name"]) else entries_ok)(r["entries"]):
                    return "entries"
            elif r["op"] == "transfer" and not (isinstance(r["to"], str) and len(r["to"]) == 64 and _HEX.match(r["to"]) and r["to"] != r["owner"]):
                return "to"
            # «give» (owner 1.1.2027 16:38): the owner gives the name up, nothing else to check (no fee, no fields)
        except (KeyError, TypeError, AttributeError):
            return "format"
        return None

    def _put(self, r, seen):
        d = self.recs.setdefault(r["name"], {})
        rid = rec_id(r)
        if rid in d:
            return False
        d[rid] = {"r": r, "seen": seen}
        if r["op"] in ("claim", "renew") and r.get("fee"):
            self.fees.setdefault(f"{r['fee']['from']}:{r['fee']['counter']}", rid)
        return True

    def add(self, r, check_ledger=True, certified=False) -> str:
        """Take over a record heard from outside: 'new' | 'known' | 'invalid:<reason>'."""
        now = int(self.clock())
        why = self.check(r, check_ledger)
        if why:
            return "invalid:" + why
        if r["t"] > now + WINDOW:
            return "invalid:future"
        with self.lock:
            if is_commit(r):   # a commit names no name: kept apart, covered like a claim (no flood from empty keys)
                if r["name"][len(COMMIT):] in self.commits:
                    return "known"
                if not certified and self.cover_fn and self.cover_fn(r["owner"]) < self.price_now("x" * nameprice.LONG_LEN)["price"]:
                    return "invalid:uncovered"
                self._put_commit(r, now)
                self._save()
                return "new"
            if rec_id(r) in self.recs.get(r["name"], {}):
                return "known"
            held = self.recs.get(r["name"], {})
            if not certified and len(held) >= MAX_RECS_PER_NAME:
                return "invalid:full"   # a certified bundle always fits (security audit 6373: 60 free records shut the owner out)
            if not certified and sum(1 for x in held.values() if x["r"].get("owner") == r["owner"]) >= MAX_RECS_PER_SIGNER:
                return "invalid:full"   # one key fills no name alone (security audit 6373)
            if r["op"] in ("claim", "renew") and r.get("fee") and self.fees.get(f"{r['fee']['from']}:{r['fee']['counter']}", rec_id(r)) != rec_id(r):
                return "invalid:fee-reused"
            if r["op"] in ("set", "transfer") and not certified and not self._owner_ok(r, now):
                return "invalid:owner"   # only the owner of a claimed name (audit dc24: any key filled 60 records on any name)
            if needs_fee(r) and not certified and self.cover_fn and self.cover_fn(r["owner"]) < self.fee_due(r):
                return "invalid:uncovered"   # a provisional claim costs nothing yet, but the money must be there
            self._put(r, now)
            self._save()
        return "new"

    def _owner_ok(self, r, now) -> bool:
        """May this set/transfer be kept provisionally: the name has a current period (a claim exists, not lapsed) and the
        signer is its owner by the state this node sees (certified or provisional). A certified record skips this (its
        confirmers checked the owner, and a bundle may reach a cache before the claim it follows)."""
        s = self.state(r["name"], now)
        return s["status"] != "free" and s.get("owner") == r["owner"]

    # ---------- certificates of the confirmers ----------
    def _fee_paid(self, b) -> bool:
        """The fee of a certified claim/renewal: a receipt of the owner to the rule account that pays it out again (FEE_TO; the Team account for fees
        certified before 15.12.2026) with the reference
        «namefee:<record id>», itself certified by the confirmers. A record that needs no fee is always «paid»."""
        r = b["record"]
        if not needs_fee(r):
            return True
        q, fc = b.get("fee"), b.get("fee_cert")
        if not isinstance(q, dict) or not isinstance(fc, dict) or not self.committee_fn:
            return False
        try:
            if (q["from"] != r["owner"] or q["to"] not in FEE_PAYEES or q["network"] != self.network_fn()
                    or q["reference"] != FEE_REF + rec_id(r) or type(q["amount"]) is not int or q["amount"] < self.fee_due(r, b)
                    or not verify(q["from"], _fee_text(q), q["sig"])):
                return False
            from .balance import commitment as receipt_commitment, receipt_id
            if notary.subject(fc) != (receipt_id(q), receipt_commitment(q)) or type(fc.get("epoch")) is not int:
                return False
            return notary.check_cert(fc, self.committee_fn(fc["epoch"]))
        except (KeyError, TypeError, ValueError):
            return False

    def add_bundle(self, b) -> bool:
        """A certified record (from gossip or my own collection): {record, cert[, fee, fee_cert]}. The record is taken over,
        the certificate checked against the committee of its epoch; a fee may arrive later in a second bundle. True when
        something new was kept."""
        if not isinstance(b, dict) or not isinstance(b.get("record"), dict) or not self.committee_fn:
            return False
        r = b["record"]
        try:
            if not chained(r) or self.check(r, check_ledger=False) or not check_cert(b.get("cert"), r, self.committee_fn):
                return False
            if r["t"] > int(self.clock()) + WINDOW:
                return False   # dated in the future: the slot would be locked while the name is unusable (audit dc24)
        except (KeyError, TypeError, AttributeError):
            return False
        if is_commit(r):   # a certified commit: kept with its certificate until it is revealed or forgotten
            h = r["name"][len(COMMIT):]
            with self.lock:
                if self.commits.get(h, {}).get("cert"):
                    return False
                self.add(r, check_ledger=False, certified=True)
                if h not in self.commits:
                    return False
                self.commits[h]["cert"] = b["cert"]
                self._save()
            return True
        res = self.add(r, check_ledger=False, certified=True)
        if res.startswith("invalid"):
            return False
        rid = rec_id(r)
        with self.lock:
            have = self.certs.setdefault(r["name"], {}).get(rid)
            new = {"record": r, "cert": b["cert"], "fee": b.get("fee"), "fee_cert": b.get("fee_cert")}
            if have is not None:
                if self._fee_paid(have) or not (self._fee_paid(new) or (new["fee"] and not have.get("fee"))):
                    return False
            self.certs[r["name"]][rid] = new
            self._save()
        return True

    def bundles(self, name=None, limit=400) -> list:
        with self.lock:
            out = [b for n, d in self.certs.items() if name is None or n == name for b in d.values()]
        return out[:limit]

    def bundle(self, rid):
        with self.lock:
            for d in self.certs.values():
                if rid in d:
                    return d[rid]
        return None

    def _chain(self, name) -> list:
        """The certified records of a name in chain order: from the first claim (prev "") on, each slot's certified record
        (complete: a needed fee is paid). Two certificates for one slot would need confirmers with more than 1/3 of the
        stake voting twice; even then every node picks the same one (older certificate, then record id)."""
        with self.lock:
            done = [b for b in self.certs.get(name, {}).values() if self._fee_paid(b)]
        succ = {}
        for b in done:
            succ.setdefault(b["record"]["prev"], []).append(b)
        chain, cur, seen = [], "", set()
        while cur in succ:
            b = min(succ[cur], key=lambda b: (b["cert"]["epoch"], rec_id(b["record"])))
            rid = rec_id(b["record"])
            if rid in seen:
                break
            seen.add(rid)
            chain.append(b)
            cur = rid
        return chain

    def head(self, name, certified_only=False) -> str:
        """Record id the next record of this name follows: the last applied record of the chain (certified, or a provisional
        one on top of it unless certified_only)."""
        per, applied, chain = self._fold(name, certified_only)
        ids = [rec_id(b["record"]) for b in chain]
        return (applied[-1] if applied and not certified_only else (ids[-1] if ids else ""))

    def vote_for(self, r, key, committee, now_epoch=None):
        """My vote as a confirmer for a name record, or None. Votes only for a chained record that follows the certified
        head, applies to the certified state and (claim/renewal) is covered; at most ONE record per slot. A reservation
        whose fee never came opens the slot again after FEE_EPOCHS (the vote then names a later epoch, so it is no double
        vote); a slot whose fee this confirmer voted for stays with that record for good."""
        if not isinstance(r, dict) or key.id not in committee.weights:
            return None
        try:
            if not chained(r) or self.check(r, check_ledger=False):
                return None
            if r["t"] > int(self.clock()) + WINDOW:
                return None   # like add(): a record from the future gets no vote (audit dc24: one fee bought t + 1 year)
        except (KeyError, TypeError, AttributeError):
            return None
        e = committee.epoch if now_epoch is None else now_epoch
        rid, slot = rec_id(r), slot_of(r)
        with self.lock:
            if is_commit(r):   # one certified commit per hash; the wallet must be good for the cheapest name
                h = r["name"][len(COMMIT):]
                old = self.voted.get(slot)
                if old is not None and old["rid"] != rid:
                    return None
                if old is None:
                    if self.commits.get(h, {}).get("cert") or (self.cover_fn and self.cover_fn(r["owner"]) < self.price_now("x" * nameprice.LONG_LEN)["price"]):
                        return None
                    self.voted[slot] = {"rid": rid, "epoch": e, "fee": False, "paid": False}
                    self._save()
                if h not in self.commits:
                    self._put_commit(r, int(self.clock()))
                return notary.sign_vote(key, self.network_fn(), committee.epoch, slot, commitment(r))
            if r["prev"] != self.head(r["name"], certified_only=True):
                return None
            old = self.voted.get(slot)
            if old is None or old["rid"] != rid:
                if old is not None and (old.get("paid") or not old.get("fee") or e - old["epoch"] <= FEE_EPOCHS):
                    return None
                if not self._applies(r):
                    return None
                if needs_commit(r) and not self.reveal_ok(r, e):
                    return None   # a paid claim without a commit certified in an earlier epoch: maybe a copycat
                if needs_fee(r) and self.cover_fn and self.cover_fn(r["owner"]) - self._reserved(r["owner"], e, slot) < self.fee_due(r):
                    return None   # task 93e2: the money is good for every reservation this confirmer holds open for the owner
                self.voted[slot] = {"rid": rid, "epoch": e, "fee": needs_fee(r), "paid": False, "owner": r["owner"],
                                    "due": int(self.fee_due(r)) if needs_fee(r) else 0}
                if len(self.voted) > 20000:
                    for k in list(self.voted)[:len(self.voted) - 20000]:
                        del self.voted[k]
                self._save()
            if rid not in self.recs.get(r["name"], {}):
                self._put(r, int(self.clock()))
        return notary.sign_vote(key, self.network_fn(), committee.epoch, slot, commitment(r))

    def _reserved(self, owner, e, slot) -> int:
        """Task 93e2 (decentralisation audit: a reservation cost nothing, so a key with one fee's balance could hold any
        number of names for FEE_EPOCHS each, and again with a new key, a name could be blocked for ever): what this
        confirmer has already given its vote to as UNPAID reservations of `owner`, still inside their fee window. The
        balance must cover the new reservation on top. No cap, nothing per wallet: capital in proportion to what is held."""
        return sum(int(v.get("due") or 0) for k, v in self.voted.items()
                   if k != slot and v.get("owner") == owner and v.get("fee") and not v.get("paid")
                   and e - v.get("epoch", e) <= FEE_EPOCHS)

    def _applies(self, r) -> bool:
        """Does this record apply to the CERTIFIED state right now (what a confirmer checks before its vote)?"""
        now = int(self.clock())
        s = self.state(r["name"], now, certified_only=True)
        if r["op"] == "claim":
            if s["status"] != "free":
                return False
            for other in list(self.recs):
                if other != r["name"] and same_word(other, r["name"]) and self.state(other, now, certified_only=True).get("owner") not in (None, r["owner"]):
                    return False
            if is_nick(r["name"]) and self.other_nick(r["owner"], r["name"], now, certified_only=True):
                return False   # one @name per wallet (owner 1.1.2027 16:38): the handle held now must be given up first (op «give»)
            return True   # no cap on web names (owner 15.12.2026 17:15, 1.1.2027 16:38): the price is the only limit
        if s.get("owner") != r["owner"]:
            return False
        return s["status"] == "active" if r["op"] == "transfer" else s["status"] in ("active", "grace")

    def fee_vote_ok(self, q, b, now_epoch) -> bool:
        """Before a confirmer votes for a receipt: a name fee («namefee:<record id>») only together with the certified
        reservation of exactly this record, and only while this confirmer did not give the slot to another record (and,
        without an earlier fee vote here, within FEE_EPOCHS of the reservation). Other receipts pass."""
        ref = q.get("reference") if isinstance(q, dict) else None
        if not isinstance(ref, str) or not ref.startswith(FEE_REF):
            return True
        if not isinstance(b, dict) or not isinstance(b.get("record"), dict) or rec_id(b["record"]) != ref[len(FEE_REF):]:
            return False
        r = b["record"]
        try:
            if not chained(r) or not needs_fee(r) or not check_cert(b.get("cert"), r, self.committee_fn):
                return False
            if q.get("to") != FEE_TO or q.get("from") != r["owner"] or q.get("amount", 0) < self.fee_due(r, b):
                return False
        except (KeyError, TypeError, AttributeError):
            return False
        with self.lock:
            old = self.voted.get(slot_of(r))
            if old is not None and old["rid"] != rec_id(r):
                return False
            return bool(old and old.get("paid")) or now_epoch <= b["cert"]["epoch"] + FEE_EPOCHS

    def fee_voted(self, q, b, now_epoch):
        """After my vote for a name fee: the slot stays with this record for good."""
        r = b["record"]
        with self.lock:
            old = self.voted.get(slot_of(r)) or {"epoch": now_epoch}
            self.voted[slot_of(r)] = {"rid": rec_id(r), "epoch": old["epoch"], "fee": True, "paid": True}
            self._save()

    def pending(self, owner, now=None) -> list:
        """Records of this wallet that wait for their certificate: [{name, op, rid, record, stage}], oldest first.
        stage: «reserved» (my commit, the name is revealed in the next epoch), «provisional» (no certificate yet), «fee»
        (reserved, the fee is not certified yet), «lost» (another record holds the slot: nothing was paid)."""
        out = []
        with self.lock:
            for h, m in self.mine.items():
                if m["owner"] == owner:
                    out.append({"name": m["name"], "op": "claim", "rid": h, "record": None, "stage": "reserved", "t": m["t"],
                                "fee_due": self.price_now(m["name"])["price"], "applied": False,
                                "committed": bool(self.commits.get(h, {}).get("cert"))})
            names_ = [n for n, d in self.recs.items() if any(x["r"]["owner"] == owner and chained(x["r"]) for x in d.values())]
        for name in names_:
            chain = self._chain(name)
            ids = {rec_id(b["record"]) for b in chain}
            slots = {b["record"]["prev"] for b in chain}
            with self.lock:
                mine = sorted((x["r"] for x in self.recs.get(name, {}).values() if x["r"]["owner"] == owner and chained(x["r"])),
                              key=lambda r: (r["t"], _PRIO[r["op"]]))
                certs = dict(self.certs.get(name, {}))
            _per, applied, _c = self._fold(name)
            for r in mine:
                rid = rec_id(r)
                if rid in ids:
                    continue
                if r["prev"] in slots or (r["prev"] not in ids and r["prev"] != "" and rid not in applied):
                    stage = "lost"
                elif rid in certs:
                    stage = "fee"
                else:
                    stage = "provisional"
                out.append({"name": name, "op": r["op"], "rid": rid, "record": r, "stage": stage, "t": r["t"],
                            "fee_due": self.fee_due(r, certs.get(rid)) if needs_fee(r) else 0, "applied": rid in applied})
        out.sort(key=lambda p: p["t"])
        return out

    # ---------- the fold ----------
    @staticmethod
    def _order(x):
        """A record cannot claim to be older than it was seen: past the tolerance, arrival time counts (anti back-dating)."""
        r, seen = x["r"], x["seen"]
        return (seen if seen - r["t"] > WINDOW else r["t"], _PRIO[r["op"]], rec_id(r))

    def _fold(self, name, certified_only=False):
        """Fold without the look-alike rule: (ownership periods [{owner, start, expiry, end, entries, seq, confirmed}],
        ids of the provisional records applied, the certified chain). First the certified chain, in chain order; then, on
        top of its head, the provisional records that follow it (a chained record only when its `prev` is the head or a
        provisional record applied before; records of the older form only while the name has no certified record)."""
        chain = self._chain(name)
        cert_ids = {rec_id(b["record"]) for b in chain}
        items, last = [], 0
        for b in chain:   # a record counts from its certificate on (an offline claim cannot date itself back) and never
            # from later than the end of its certificate's epoch (a date ahead cannot stretch the paid year, audit dc24)
            last = max(last, min(b["record"]["t"], (b["cert"]["epoch"] + 1) * notary.EPOCH_S), b["cert"]["epoch"] * notary.EPOCH_S)
            items.append((b["record"], last, True))
        if not certified_only:
            with self.lock:
                rest = sorted((x for x in self.recs.get(name, {}).values() if rec_id(x["r"]) not in cert_ids), key=self._order)
            for x in rest:
                if chain and not chained(x["r"]):
                    continue
                items.append((x["r"], max(last, self._order(x)[0]), False))
        periods, cur, applied = [], None, []
        heads = {rec_id(chain[-1]["record"]) if chain else ""}
        for r, key, certified in items:
            if not certified and chained(r) and r["prev"] not in heads:
                continue     # follows another record than the head: lost against the certified one (or a stale branch)
            if cur and key > cur["expiry"] + GRACE:      # the name lapsed before this record
                cur["end"] = cur["expiry"] + GRACE
                periods.append(cur)
                cur = None
            if r["op"] == "claim":
                if cur is not None:
                    continue
                # one year from the payment (owner 16.12.2026 15:33); the wallet's free name never lapses
                cur = {"owner": r["owner"], "start": key, "tie": rec_id(r), "expiry": NEVER if is_free(r) else key + YEAR,
                       "entries": None, "seq": -1, "end": None, "confirmed": certified}
            elif cur is None or r["owner"] != cur["owner"]:
                continue
            elif r["op"] == "give":
                # the owner gives the name up (one @name per wallet, owner 1.1.2027 16:38: a rename gives the old handle up,
                # the free random name included); the period ends here, the name is free for everybody from this moment
                if not certified:
                    cur["confirmed"] = False
                    if chained(r):
                        heads.add(rec_id(r))
                        applied.append(rec_id(r))
                cur["end"], cur["given"] = key, True
                periods.append(cur)
                cur = None
                continue
            elif r["op"] == "renew":
                cur["expiry"] = NEVER if is_free(r) else max(cur["expiry"], key + YEAR)   # the year starts again with this payment
            elif r["op"] == "set":
                if r["seq"] <= cur["seq"]:
                    continue
                cur["entries"], cur["seq"] = r["entries"], r["seq"]
                if r.get("main") is True:      # «Use as main name»: the newest such set names the wallet's main handle
                    cur["main_t"] = key
            elif r["op"] == "transfer":
                periods.append(dict(cur, end=key))
                cur = {"owner": r["to"], "start": key, "tie": rec_id(r), "expiry": cur["expiry"], "entries": None, "seq": -1,
                       "end": None, "confirmed": certified}
            if not certified:
                cur["confirmed"] = False
                if chained(r):
                    heads.add(rec_id(r))
                    applied.append(rec_id(r))
        if cur:
            periods.append(cur)
        return periods, applied, chain

    def _raw(self, name, certified_only=False):
        return self._fold(name, certified_only)[0]

    def _skeleton_blocked(self, name, per, certified_only=False):
        """True if a look-alike name of another owner was (and still is) taken before this period began. A provisional
        period never blocks a confirmed one."""
        for other in list(self.recs):
            if other != name and same_word(other, name):
                for p in self._raw(other, certified_only):
                    if per.get("confirmed") and not p.get("confirmed"):
                        continue
                    if p["owner"] != per["owner"] and (p["start"], p["tie"]) < (per["start"], per["tie"])                             and (p["end"] is None or p["end"] > per["start"]) and p["expiry"] + GRACE > per["start"]:
                        return True
        return False

    def state(self, name, now=None, certified_only=False):
        """Current state of a name: {status, owner, expires, grace_until, entries, confirmed} or {status: 'free'}.
        status: active | grace (expired, only the owner may renew) | free. confirmed: the state rests on certified records
        only (else provisional: a record without certificate is part of it)."""
        now = int(now if now is not None else self.clock())
        with self.lock:
            per = [p for p in self._raw(name, certified_only) if not self._skeleton_blocked(name, p, certified_only)]
            if not per:
                return {"status": "free", "name": name}
            p = per[-1]
            if p.get("given") and now >= p["end"]:   # given up by its owner (op «give»): free from that moment
                return {"status": "free", "name": name, "given": p["owner"], "given_at": p["end"]}
            if now > p["expiry"] + GRACE:
                return {"status": "free", "name": name, "lapsed": p["owner"]}
            status = "active" if now <= p["expiry"] else "grace"
            return {"status": status, "name": name, "owner": p["owner"], "since": p["start"], "expires": p["expiry"],
                    "grace_until": p["expiry"] + GRACE, "entries": p["entries"] or {}, "seq": p["seq"],
                    "confirmed": bool(p.get("confirmed")), "main_t": p.get("main_t", 0), "never_expires": p["expiry"] >= NEVER}

    def fee_log(self, limit=8):
        """Every fee this node knows of (claims and renewals, inside the record or certified with it): count, total,
        latest. New fees go to the rule account (FEE_TO) and into the next round's reward; `team` is what went to the Team account before 15.12.2026."""
        with self.lock:
            qs = [(x["r"], x["r"]["fee"]) for d in self.recs.values() for x in d.values()
                  if x["r"]["op"] in ("claim", "renew") and isinstance(x["r"].get("fee"), dict)]
            qs += [(b["record"], b["fee"]) for d in self.certs.values() for b in d.values() if self._fee_paid(b) and b.get("fee")]
        fees = [{"name": r["name"], "op": r["op"], "amount": q["amount"], "t": r["t"], "from": r["owner"], "to": q["to"]}
                for r, q in qs if q.get("to") in FEE_PAYEES]
        fees.sort(key=lambda f: -f["t"])
        pot = [f for f in fees if f["to"] == FEE_TO]
        return {"to": FEE_TO, "count": len(pot), "total": sum(f["amount"] for f in pot), "latest": fees[:limit],
                "team": sum(f["amount"] for f in fees if f["to"] == TEAM_ACCOUNT)}

    def pot_fees(self, r: int, start: int = reward.START, round_s: int | None = None, older: bool = False) -> int:
        """The name fees round r pays out again (owner 16.12.2026 15:07: fees join the next round's reward, split like
        it): every certified fee to FEE_TO whose fee certificate was made in epoch e such that round r is the FIRST round
        that opens at or after the end of that epoch ((e + 1) * EPOCH_S). Deterministic for every node holding the same
        certificates, and always a round in the future when the certificate is made (the certificate has at least the
        rest of its epoch plus two rounds to reach every node before that round is settled). Fees to the Team account
        (before 15.12.2026) are not part of it. Up to 0.65 the fees of «round r-1» joined the relay pot of r; with 0.67
        (task 85c1) they burned; since 0.71 (task 0e32) this.

        older=True (networks with the tag «payout:whole», task 6042, 21.12.2026): the fees of the OLDER record form too,
        paid while no stake committee existed (the record carries its receipt to FEE_TO, no certificate: the audit 4de8
        found them burning, docs/REWARD.md §15/§17). Their anchor is the record time `t` signed by the owner (epoch e =
        t // EPOCH_S), same boundary rule, so every node holding the record names the same round; a record that reaches
        a node after that round was settled leaves that node's view short (like a late certificate), which is why the
        rule is only in networks that started with it (the dress rehearsal 5 and older stay bit for bit)."""
        return sum(f["amount"] for f in self.pot_sources(r, start, round_s, older))

    def pot_sources(self, r: int, start: int = reward.START, round_s: int | None = None, older: bool = False) -> list:
        """Where the fees of round r's pot come from (owner 1.1.2027 15:54, task a9ed: «when somebody buys something,
        everybody else earns with it»): one {"name", "op" (claim | renew), "amount"} per fee that pot_fees counts, by the
        same rule, largest first. For the display only (Explorer, History): the pot a round pays is the certified body's
        `fees`; a node that missed a certificate lists less here than the body holds."""
        out = []
        round_s = round_s or reward.ROUND_S
        with self.lock:
            for d in self.certs.values():
                for b in d.values():
                    q, fc = b.get("fee"), b.get("fee_cert")
                    if (isinstance(q, dict) and q.get("to") == FEE_TO and isinstance(fc, dict)
                            and type(fc.get("epoch")) is int and self._fee_paid(b)
                            and reward.round_of((fc["epoch"] + 1) * notary.EPOCH_S + round_s - 1, start, round_s) == r):
                        rec = b.get("record") or {}
                        out.append({"name": str(rec.get("name") or ""), "op": str(rec.get("op") or "claim"), "amount": q["amount"]})
            if older:
                for d in self.recs.values():
                    for x in d.values():
                        rec = x["r"]
                        q = rec.get("fee")
                        if (rec.get("op") in ("claim", "renew") and not chained(rec) and isinstance(q, dict)
                                and q.get("to") == FEE_TO and type(q.get("amount")) is int and type(rec.get("t")) is int
                                and reward.round_of((notary.epoch_of(rec["t"]) + 1) * notary.EPOCH_S + round_s - 1,
                                                    start, round_s) == r):
                            out.append({"name": str(rec["name"]), "op": rec["op"], "amount": q["amount"]})
        out.sort(key=lambda f: (-f["amount"], f["name"]))
        return out

    def owned_by(self, owner, now=None, nick=False, certified_only=False):
        """Active or grace names of a wallet in ONE space: domains (default) or nicknames (nick=True)."""
        now = int(now if now is not None else self.clock())
        out = []
        for name in list(self.recs):
            if is_nick(name) != nick:
                continue
            s = self.state(name, now, certified_only)
            if s.get("owner") == owner:
                out.append(s)
        return sorted(out, key=lambda s: s["name"])

    def paid_count(self, owner, now=None, nick=False, certified_only=False) -> int:
        """Chosen (paid) names of a wallet in one space (the free name is not one); a count for the display only."""
        return len([s for s in self.owned_by(owner, now, nick, certified_only) if not (nick and free_form(s["name"]))])

    def price(self, name, owner, now=None) -> int:
        """What a claim or renewal of this name costs this wallet today, in units: its own free name costs nothing, any
        other name the same for everybody (relay days by length x the daily wage of a relay place, price_now). No ladder
        by names held, no cap (owner 16.12.2026 15:33)."""
        if is_free({"name": name, "owner": owner}):
            return 0
        return self.price_now(name)["price"]

    def quote(self, name, owner) -> dict:
        """The price with its basis for the app: {price, days, days_text, wage, places, known, free}."""
        q = dict(self.price_now(name))
        q["free"] = is_free({"name": name, "owner": owner})
        if q["free"]:
            q["price"] = 0
        q["rounds"] = list(q["rounds"])
        return q

    def can_claim(self, name, owner, now=None):
        """None if the wallet may claim it now, else the reason. One name for everything (15.12.2026): @hanspeter and the
        older domain hanspeter.byte are the same word, so the word (and its look-alikes) belongs to one wallet in both."""
        why = check_name(name)
        if why:
            return why
        free = is_free({"name": name, "owner": owner})
        if free_like(name) and not free:
            return "This form is kept for free names (word + 6 digits); pick another name"
        s = self.state(name, now)
        if s["status"] != "free":
            return "This name is taken" if s["owner"] != owner else "You already own this name"
        for other in list(self.recs):
            if other != name and same_word(other, name) and self.state(other, now).get("owner") not in (None, owner):
                return "This name is taken" if label(other) == label(name) else f"Too similar to the existing name {display(other)}"
        return None   # no cap per wallet: the price is the only limit (owner 15.12.2026 17:15, 16.12. 15:33)

    # ---------- nicknames: a person behind a handle ----------
    def nick_targets(self, s):
        """Where a nickname points: its entries, or (always) the wallet that owns it."""
        tg = list((s.get("entries") or {}).get("", []))
        if not any(t["kind"] == "wallet" for t in tg):
            tg.insert(0, {"kind": "wallet", "value": s["owner"]})
        return tg

    @staticmethod
    def _main_first(s):
        """Order of handles: the one last marked main (set with «main»: true) first, else a chosen name before the free
        one, else the oldest."""
        return (-s.get("main_t", 0), free_form(s["name"]), s["since"], s["name"])

    def nick_of_wallet(self, owner, now=None):
        """The main handle of a wallet, e.g. "@hanspeter", or "": the one its owner marked main, else the oldest active."""
        mine = [s for s in self.owned_by(owner, now, nick=True) if s["status"] == "active"]
        mine.sort(key=self._main_first)
        return mine[0]["name"] if mine else ""

    def main_nicks(self, now=None):
        """wallet -> its main @name for every wallet at once (one pass; what nick_of_wallet gives, for lists like the explorer)."""
        best = {}
        for name in list(self.recs):
            if not is_nick(name):
                continue
            s = self.state(name, now)
            if s["status"] != "active" or not s.get("owner"):
                continue
            o = s["owner"]
            if o not in best or self._main_first(s) < self._main_first(best[o]):
                best[o] = s
        return {o: s["name"] for o, s in best.items()}

    def other_nick(self, owner, name=None, now=None, certified_only=False) -> str:
        """The @name the wallet holds apart from `name`, or "". ONE @name per wallet, the chip's purse (owner 1.1.2027
        16:38): a claim of another handle is a rename, the node gives the held one up first (record op «give»,
        node._give_other_nick), and the confirmers refuse a second handle (vote_for). The free random name is that one handle
        until a chosen name replaces it, and it can be taken back for nothing. Web names (word.byte) have no such limit."""
        for s in self.owned_by(owner, now, nick=True, certified_only=certified_only):
            if s["name"] != name and s["status"] in ("active", "grace"):
                return s["name"]
        return ""

    def nick_of_device(self, device, now=None):
        """The handle whose entries name this device (node target), or "" (so a contact card can show @name)."""
        best = None
        for name in list(self.recs):
            if not is_nick(name):
                continue
            s = self.state(name, now)
            if s["status"] != "active":
                continue
            if any(t["kind"] == "node" and t["value"] == device for t in (s.get("entries") or {}).get("", [])):
                if best is None or self._main_first(s) < self._main_first(best):
                    best = s
        return best["name"] if best else ""

    def search_nicks(self, text, n=10, now=None):
        """Find people by what somebody typed («Hans-Peter», «hanspeter», «@hans»): exact handle first, then handles that
        start with or contain the word (hyphens ignored), then look-alikes (same skeleton). Only active handles; each hit
        is a summary {name, label, owner, targets, since, expires, match}."""
        q = normalize_nick(text)
        if len(q) < 2:
            return []
        flat_q, sk_q = q.replace("-", ""), skeleton(q)
        hits = []
        for name in list(self.recs):
            if not is_nick(name):
                continue
            s = self.state(name, now)
            if s["status"] != "active":
                continue
            w = label(name)
            flat = w.replace("-", "")
            if w == q or flat == flat_q:
                rank = 0
            elif flat.startswith(flat_q):
                rank = 1
            elif flat_q in flat:
                rank = 2
            elif skeleton(w) == sk_q:
                rank = 3
            else:
                continue
            hits.append((rank, s["since"], {"name": name, "label": w, "owner": s["owner"], "targets": self.nick_targets(s),
                                            "since": s["since"], "expires": s["expires"],
                                            "match": ("exact", "starts", "contains", "look-alike")[rank]}))
        hits.sort(key=lambda h: (h[0], h[1], h[2]["name"]))
        return [h[2] for h in hits[:n]]

    # ---------- resolving ----------
    def resolve(self, text, now=None, _depth=0):
        """Name text -> {status, name, sub, owner, targets, expires, proof, mount, path}. proof = the records, checkable
        offline. A path below the name (word.byte/shop/a.html) goes to the entry with the longest matching key («shop»,
        «app/x», «live/gps»); `mount` is that key, `path` the rest (the file inside the site, the program's path)."""
        p = parse(text)
        if not p or check_name(p[0]):
            return {"status": "invalid", "text": text}
        name, sub = p
        segs = split(text)[1]
        s = self.state(name, now)
        if s["status"] == "free" and not is_nick(name):   # word.byte without an older domain: the site of the name @word
            n = self.state(NICK + name, now)
            if n["status"] != "free":
                # blog.word.byte is word.byte/blog (one entry, two spellings)
                key, targets, rest = mount_of(n["entries"], (sub.split(".")[::-1] if sub else []) + segs, site_of)
                if sub and not key:
                    targets = []
                return {"status": n["status"] if targets else "no-entry", "name": name, "sub": sub, "owner": n["owner"],
                        "expires": n["expires"], "targets": targets, "proof": self.proof(NICK + name),
                        "confirmed": n["confirmed"], "handle": NICK + name, "mount": key, "path": "/".join(rest)}
        if s["status"] == "free":
            return {"status": "free", "name": name, "sub": sub}
        if is_nick(name):   # a person: the wallet (always) and the devices the owner named; no sub levels, no aliases
            return {"status": s["status"], "name": name, "sub": "", "owner": s["owner"], "expires": s["expires"],
                    "targets": self.nick_targets(s), "proof": self.proof(name), "confirmed": s["confirmed"]}
        ent = s["entries"]
        key, rest = sub, segs
        if sub:
            targets = ent.get(sub) or ent.get("*")
        else:
            key, targets, rest = mount_of(ent, segs, lambda e: e.get(""))
        out = {"status": s["status"], "name": name, "sub": sub, "owner": s["owner"], "expires": s["expires"],
               "targets": targets or [], "proof": self.proof(name), "confirmed": s["confirmed"], "mount": key,
               "path": "/".join(rest)}
        if not targets:
            out["status"] = "no-entry" if s["status"] == "active" else s["status"]
        if targets and targets[0]["kind"] == "name" and _depth < 3:
            out["via"] = self.resolve(targets[0]["value"], now, _depth + 1)
        return out

    def proof(self, name):
        with self.lock:
            return [x["r"] for x in sorted(self.recs.get(name, {}).values(), key=self._order)]

    def all_records(self, limit=400):
        with self.lock:
            out = [x["r"] for d in self.recs.values() for x in d.values()]
        return out[:limit]

    def aliases(self, now=None):
        """{target value: 'sub.name.byte'} for every active name: Search and the browser show the readable name instead
        of SERVICE.NODE.byte. The first (apex) entry wins; a value pointed to by several names gets the oldest one."""
        out = {}
        found = []
        for name in list(self.recs):
            s = self.state(name, now)
            if s["status"] != "active":
                continue
            if is_nick(name):      # a name shows its site at word.byte (an older domain of the same word comes first)
                for t in site_of(s["entries"]):
                    found.append((s["since"] + 1, label(name) + "." + TLD, t["value"]))
            for sub, targets in s["entries"].items():
                if sub == "*" or (is_nick(name) and sub == ""):
                    continue
                for t in targets:
                    if t["kind"] in ("service", "node", "content", "app"):   # a path mount reads word.byte/blog
                        text = label(name) + "." + TLD + "/" + sub if path_key(sub) and (is_nick(name) or "/" in sub) else                             (sub + "." if sub else "") + name + "." + TLD
                        found.append((s["since"] + 2 if "/" in text else s["since"], text, t["value"]))
        for _, text, value in sorted(found):
            out.setdefault(value, text)
        return out

    def suggest(self, base, owner=None, n=5, now=None):
        """Free, valid names derived from a word (choose instead of typing): base, base1-style endings. A base that starts
        with @ gives nickname suggestions ("@hanspeter", "@hanspeter-ch", ...)."""
        nick = is_nick(base or "")
        stem = re.sub(r"[^a-z0-9]", "", label(base or "").lower())[:20] or ("me" if nick else "byte")
        if nick:
            ends = (stem, stem + "-ch", "its-" + stem, stem + "-here", stem + "-real", stem + "-one", "the-" + stem)
        else:
            ends = (stem, stem + "-net", stem + "-byte", "my-" + stem, stem + "-home", stem + "-one", stem + "-live")
        out = []
        for c in ends:
            c = (NICK + c) if nick else c
            if self.can_claim(c, owner or "", now) is None and c not in out:
                out.append(c)
            if len(out) >= n:
                break
        return out


def mount_of(entries, segs, apex):
    """Longest path prefix wins: (entry key, its targets, the rest of the path). Nothing matches: the apex entry
    (`apex(entries)`, the main site) gets the whole path, as before path mounts existed."""
    entries = entries or {}
    for i in range(min(len(segs), MAX_PATH_DEPTH), 0, -1):
        key = "/".join(segs[:i])
        if key in entries and path_key(key):
            return key, entries[key], segs[i:]
    return "", apex(entries), segs


def verify_proof(records, network, now=None, clock=None):
    """Third party, offline: fold a proof (the records of one name) and return the state. No ledger needed beyond the
    signature of the fee receipts."""
    n = Names(None, lambda: network, None, clock=(lambda: now) if now else time.time)
    for r in records:
        n.add(r, check_ledger=False)
    return n
