"""Three-word address: a short, pronounceable ID that is bound to the public key.

Derivation (version 1, never change, otherwise all addresses change):
  h  = SHA-256("BYTE-address-v1" | key)      n = first 8 bytes of h  mod 7776^3   -> three numbers 0..7775
  p  = SHA-256("BYTE-check-v1" | key)        -> four check characters (alphabet without 0/O/1/I/L)
The numbers index one wordlist of 7776 words.

Security limit (honest): 7776^3 = 4.7*10^11 addresses (38.8 bits). That is enough to find and to detect mix-ups,
not to prove: whoever computes a lot can generate a key that yields the same three words.
So the rule is: the address only says whom you are looking for; trust goes to the key (QR, contact, check characters).
Two keys with the same address are shown by the app as a mix-up, each with its own check characters; a saved
contact is bound to its key (address with a different key = warning).

Resolution without a central place: signed address cards (key + X25519 key) are spread through the mesh and kept in
each node's directory; when space runs out, the cards that are farthest from the own node in XOR distance (as in
Kademlia) are dropped first. Offline: the same card as a QR code or text.
Wordlist: EFF Long Wordlist (CC BY 3.0, 10 words replaced).
"""
import base64
import difflib
import hashlib
import json
import os
import time

from .crypto import canonical, verify

N = 7776
HERE = os.path.dirname(os.path.abspath(__file__))
# The list is part of the protocol: fixed fingerprint, otherwise addresses would silently shift.
LIST_SHA = "14d991c6e6173840e111e8a62f3ab371036aba71c56f2d24e5c54bd0b1bc127c"
CHECK_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"   # 31 characters, nothing easily confused
QR_PREFIX = "BYTE1:"


class AddressError(ValueError):
    pass


def _load_list():
    with open(os.path.join(HERE, "words", "en.txt"), encoding="utf-8") as f:
        w = f.read().split("\n")
    if w and w[-1] == "":
        w.pop()
    if len(w) != N or hashlib.sha256("\n".join(w).encode()).hexdigest() != LIST_SHA:
        raise AddressError("The wordlist has been modified")
    return w


WORDS = _load_list()
INDEX = {w: i for i, w in enumerate(WORDS)}


# ---------- Derivation ----------
def _bytes(id_hex):
    try:
        b = bytes.fromhex(id_hex)
    except (ValueError, TypeError) as e:
        raise AddressError("Key is not a valid string") from e
    if len(b) != 32:
        raise AddressError("Key has the wrong length")
    return b


def derive(id_hex):
    """-> (a, b, c), each 0..7775."""
    h = hashlib.sha256(b"BYTE-address-v1" + _bytes(id_hex)).digest()
    n = int.from_bytes(h[:8], "big") % (N ** 3)
    return (n // N ** 2, (n // N) % N, n % N)


def check_chars(id_hex):
    """Four characters, from the whole key: tells apart two keys with the same address (shown like "K7M2")."""
    h = hashlib.sha256(b"BYTE-check-v1" + _bytes(id_hex)).digest()
    n = int.from_bytes(h[:8], "big")
    z = []
    for _ in range(4):
        n, r = divmod(n, len(CHECK_ALPHABET))
        z.append(CHECK_ALPHABET[r])
    return "".join(z)


def address_key(idx):
    return "-".join(str(i) for i in idx)


def text(idx):
    return " ".join(WORDS[i] for i in idx)


def all_texts(id_hex):
    idx = derive(id_hex)
    return {"idx": list(idx), "adr": address_key(idx), "en": text(idx), "check": check_chars(id_hex)}


# ---------- Input ----------
SEPARATORS = " \t\n\r.,;:·+/|_"


def _words_from(user_input):
    t = user_input.strip().lower()
    for z in SEPARATORS:
        t = t.replace(z, " ")
    # A hyphen separates (no list word contains one: all are a-z)
    t = t.replace("-", " ")
    return t.split()


def parse_input(user_input):
    """Three words (upper/lower case does not matter) -> list of possible number triples [(a,b,c)]."""
    w = _words_from(user_input)
    if len(w) != 3:
        raise AddressError("Please enter exactly three words.")
    unknown = [x for x in w if x not in INDEX]
    if unknown:
        raise AddressError("Unknown word: " + ", ".join(unknown))
    return [tuple(INDEX[x] for x in w)]


def suggestions(user_input, n=8):
    """Autocomplete for the word being typed (the last partial word).
    Returns [{word}]: first words starting with it, otherwise similarly spelled ones (typos)."""
    t = user_input.lower()
    w = _words_from(t)
    if not w or t.endswith(tuple(SEPARATORS)):
        return []
    part = w[-1]
    found = [x for x in WORDS if x.startswith(part)][:n]
    if not found:
        found = difflib.get_close_matches(part, WORDS, n=n, cutoff=0.6)
    return [{"word": x} for x in found][:n]


# ---------- Address card ----------
def create_card(key, x_pub):
    """Signed card: "this key (id) is reachable under this X25519 key"; the address follows from id."""
    return {"v": 1, "id": key.id, "x": x_pub,
            "sig": key.sign(b"BYTE-address-card|" + _bytes(key.id) + _bytes(x_pub))}


def card_valid(k):
    try:
        return (isinstance(k, dict) and k.get("v") == 1
                and verify(k["id"], b"BYTE-address-card|" + _bytes(k["id"]) + _bytes(k["x"]), k["sig"]))
    except (AddressError, KeyError, TypeError):
        return False


def card_info(k):
    a = all_texts(k["id"])
    return dict(a, id=k["id"], x=k["x"])


# ---------- QR / text for sharing ----------
def qr_encode(k):
    """BYTE1:<base64url(id 32 | x 32 | signature 64 | address 3x2)>  -> key AND address in one code."""
    a = derive(k["id"])
    raw = _bytes(k["id"]) + _bytes(k["x"]) + bytes.fromhex(k["sig"]) + b"".join(i.to_bytes(2, "big") for i in a)
    return QR_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def qr_decode(s):
    """-> verified card. Raises AddressError on forgery (wrong signature or address does not match the key)."""
    s = s.strip()
    if not s.startswith(QR_PREFIX):
        raise AddressError("This is not a BYTE code.")
    try:
        raw = base64.urlsafe_b64decode(s[len(QR_PREFIX):] + "=" * (-len(s) % 4))
    except ValueError as e:
        raise AddressError("The code is damaged.") from e
    if len(raw) != 134:
        raise AddressError("The code is damaged.")
    k = {"v": 1, "id": raw[:32].hex(), "x": raw[32:64].hex(), "sig": raw[64:128].hex()}
    adr = tuple(int.from_bytes(raw[128 + 2 * i:130 + 2 * i], "big") for i in range(3))
    if not card_valid(k):
        raise AddressError("Forgery detected: the signature is wrong.")
    if adr != derive(k["id"]):
        raise AddressError("Forgery detected: the address does not match the key.")
    return k


# ---------- Directory (distributed, no central place) ----------
def _distance(a_hex, b_hex):
    return int.from_bytes(hashlib.sha256(a_hex).digest(), "big") ^ int.from_bytes(hashlib.sha256(b_hex).digest(), "big")


class Directory:
    """Address cards this node knows: address -> {key -> card}. Same address, two keys = collision."""

    def __init__(self, own_id, maximum=5000, per_address=4):
        self.me = bytes.fromhex(own_id)
        self.maximum = maximum
        self.per_address = per_address
        self.cards = {}      # adr -> {id: card}
        self.first_seen = {}  # id -> when first seen

    def count(self):
        return sum(len(v) for v in self.cards.values())

    def add(self, k):
        """-> 'new' | 'known' | 'collision' (new, but the address already has a different key) | 'invalid' | 'full'"""
        if not card_valid(k):
            return "invalid"
        adr = address_key(derive(k["id"]))
        d = self.cards.setdefault(adr, {})
        if k["id"] in d:
            return "known"
        if len(d) >= self.per_address:   # protection against floods with deliberately identical addresses
            return "full"
        collision = bool(d)
        d[k["id"]] = k
        self.first_seen[k["id"]] = time.time()
        self._trim()
        return "collision" if collision else "new"

    def _trim(self):
        excess = self.count() - self.maximum
        if excess <= 0:
            return
        every = [(adr, i) for adr, d in self.cards.items() for i in d]
        every.sort(key=lambda p: _distance(self.me, hashlib.sha256(p[0].encode()).digest()), reverse=True)
        for adr, i in every:
            if excess <= 0:
                break
            if bytes.fromhex(i) == self.me:
                continue
            del self.cards[adr][i]
            self.first_seen.pop(i, None)
            if not self.cards[adr]:
                del self.cards[adr]
            excess -= 1

    def search(self, idx):
        return list(self.cards.get(address_key(idx), {}).values())

    def all(self, n=200):
        return [k for d in self.cards.values() for k in d.values()][:n]

    def card_of(self, id_hex):
        for d in self.cards.values():
            if id_hex in d:
                return d[id_hex]
        return None


# ---------- Contacts (local, voluntary) ----------
class Contacts:
    """Stored only on this device, freely chosen name; the contact is bound to the key."""

    def __init__(self, path):
        self.path = path
        self.items = []
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.items = json.load(f)

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.items, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.path)

    def find(self, id_hex):
        return next((c for c in self.items if c["id"] == id_hex), None)

    def by_address(self, idx):
        adr = address_key(idx)
        return [c for c in self.items if address_key(derive(c["id"])) == adr]

    def save(self, card, name):
        name = (name or "").strip()[:40]
        if not card_valid(card):
            raise AddressError("Invalid card")
        if not name:
            raise AddressError("Please choose a name.")
        c = self.find(card["id"])
        if c:
            c["name"] = name
        else:
            c = {"id": card["id"], "x": card["x"], "sig": card["sig"], "name": name, "since": int(time.time())}
            self.items.append(c)
        self._save()
        return c

    def delete(self, id_hex):
        self.items = [c for c in self.items if c["id"] != id_hex]
        self._save()

    def view(self):
        return [dict(all_texts(c["id"]), id=c["id"], name=c["name"]) for c in self.items]


def assess(matches, contacts=None):
    """Summary for the app. matches = list of valid cards for the searched address.
    status: unambiguous | mix_up | unknown; a warning only where the person has to look closely."""
    ks = []
    for k in matches:
        c = contacts.find(k["id"]) if contacts else None
        ks.append(dict(card_info(k), contact=c["name"] if c else None))
    if not ks:
        return {"status": "unknown", "cards": [],
                "warning": "This address is not known in the mesh yet. Is the device nearby? Then scan its QR code."}
    if len(ks) > 1:
        return {"status": "mix_up", "cards": ks,
                "warning": "Careful: two different devices have the same three words. Compare the check characters "
                           "with the device of the person you want to reach and pick exactly the right one."}
    return {"status": "unambiguous", "cards": ks, "warning": None}
