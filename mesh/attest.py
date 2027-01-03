"""Android key attestation: one place per phone in the round reward (owner 16.12.2026 12:16, task b17c).

OWNER'S DECISION (15.12.2026 23:39): the Sybil guard of the round reward is ONE PLACE PER DEVICE, proven by its security
chip; 16.12.: build Android key attestation (TEE / StrongBox, the maker's and Google's certificate chain, checked by every
node itself) so that every phone gets its own place. owner 16.12.2026 13:52: the relay reward goes ONLY to devices with a
checked chip; the former shared place of «devices without a checkable chip» is gone (they relay and earn fees, no round reward).

How it works (docs/REWARD.md section 11):
- The app makes ONE key in the phone's keystore (TEE, StrongBox when the phone has one) with an attestation CHALLENGE that
  is bound to the account and the network: sha256("BYTE-place" | network | account). The keystore answers with a
  certificate chain: leaf (our key, with the attestation extension OID 1.3.6.1.4.1.11129.2.1.17 written by the chip's
  keymaster), the maker's intermediate(s), Google's attestation root. The app hands the chain to its node, the node
  signs a RECORD with the account key and spreads it (message «attest», like stake statements).
- Every node checks a record by itself, no service asked: the signature of the account, each certificate signed by the
  next, the last one signed by one of Google's published roots (mesh/roots/android_attestation_roots.pem, 6 roots copied
  from developer.android.com on 16.12.2026), the challenge in the leaf = the challenge of THIS account, and reads the
  attestation: security level of the key (TEE 1, StrongBox 2), root of trust (boot loader locked? verified boot state?),
  the app that made the key (package name + signing digest).
- The PLACE is the CHIP's attestation key: the certificate that signed the leaf (A:<sha256 of its public key>); up to
  0.73 it was the leaf key itself, which let one locked phone make any number of places (audit 16.12.2026 K3, task e6fa).
  Every key the chip makes, from any app, is signed by that one attestation key, so one chip = one place however many
  keys, apps, profiles or clones (per device with remote key provisioning; older phones carry a batch key shared by at
  least 10,000 devices of a batch, which then share one place: one of them is drawn per round). And the place is only
  held while the chip key SIGNS the beacon messages of every round (mesh/rounds.py `chip` field, verify_chip): a record
  collected once from a phone that no longer runs the app, or whose key was deleted, is worth nothing. A phone with a
  locked boot loader and a verified boot gets its OWN place: there the operating system is the maker's and the keystore
  tells the truth about the key. An attested key from a phone
  whose boot loader is UNLOCKED (the Phone C with Magisk: `device_locked` false, boot state «unverified» or «unlocked») does
  NOT get a place and, said so, no relay reward: with an unlocked boot loader a changed system could make any number of
  «official app» keys in the same chip, one key per place would be free Sybil places. Same for keys attested only in
  software (emulators) and phones without attestation (Android below 8): no place, said so.
- Honest limits: the revocation check is a snapshot of Google's list in the build (BYTE asks no service); on phones
  with factory batch keys (Android 11 and older; phones D and E of the start network: batch certificates of 2018) one batch of at
  least 10,000 devices is ONE place; on phones with remote key provisioning (Android 13 and newer) the chip signs a
  different attestation key for every app and user profile, so there a place is one installation of the app named
  APP_PACKAGE per user profile (a handful per phone), and a leaked, not yet revoked key box is one place more. The app
  signing digest is recorded and shown, never enforced (owner 16.12.2026 17:26: no app key as a master key).
"""
import base64
import hashlib
import json
import os
import time

from .crypto import canonical, sha, verify

OID_ATTESTATION = "1.3.6.1.4.1.11129.2.1.17"
ROOTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "roots", "android_attestation_roots.pem")
# Google's revocation list for attestation certificates (https://android.googleapis.com/attestation/status), a SNAPSHOT
# copied into the build (renewed 28.12.2026, task 1b2f: Google's list of that day, 1828 serials, plus every serial of the 16.12. list
# that Google dropped since, because a compromised key stays compromised: 1896 serials; 16.12.2026 was 1881, 1855 of them «KEY_COMPROMISE» = leaked key boxes of the root scene):
# a chain with a revoked certificate gives no place (owner 16.12.2026 17:55: «geleakte Keybox»). BYTE asks no service,
# so the list is as fresh as the build; every release copies it again (tools: curl the URL into this file).
STATUS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "roots", "android_attestation_status.json")
PLACE = "A:"
APP_PACKAGE = "org.bytenet.app"   # the app name the chip must have written into the key's certificate (no key: every fork keeps it)
CHAIN_MAX = 6                   # certificates in a chain
CERT_MAX = 8192                 # bytes per certificate
# The book is bounded (audit dc24: one chip with ever new accounts filled attest.json and the gossip without end): at most
# PLACE_MAX records per place (the newest by t; a phone has a handful of user profiles, never more accounts than that),
# and records WITHOUT a place (unlocked boot loader, software key, revoked) only in memory, NOPLACE_MAX of them, never
# saved or gossiped: the own app sends its chain again when the node has no record (ui/place.js need_chain).
PLACE_MAX = 8
NOPLACE_MAX = 64
TAG_ROOT_OF_TRUST = 704
TAG_APP_ID = 709
LEVELS = {0: "software", 1: "tee", 2: "strongbox"}
BOOT = {0: "verified", 1: "self-signed", 2: "unverified", 3: "failed"}


class Bad(ValueError):
    pass


def challenge(network: str, account: str) -> bytes:
    """The attestation challenge of an account in a network: binds the chip's key to this account, nobody can re-use a
    chain of another account (sha256, 32 bytes)."""
    return sha(b"BYTE-place", str(network).encode(), str(account).encode())


# ---------- DER reading (just what the attestation extension needs) ----------

def _tlv(b: bytes, i: int):
    """(cls, constructed, tag, start, end) of the element at i."""
    if i >= len(b):
        raise Bad("DER: end of data")
    h = b[i]
    cls, constructed, tag = h >> 6, bool(h & 0x20), h & 0x1F
    i += 1
    if tag == 0x1F:
        tag = 0
        while True:
            if i >= len(b):
                raise Bad("DER: tag")
            x = b[i]
            i += 1
            tag = (tag << 7) | (x & 0x7F)
            if not x & 0x80:
                break
    if i >= len(b):
        raise Bad("DER: length")
    n = b[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or i + k > len(b):
            raise Bad("DER: length")
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    if i + n > len(b):
        raise Bad("DER: short")
    return cls, constructed, tag, i, i + n


def _children(b: bytes, start: int, end: int) -> list:
    out, i = [], start
    while i < end:
        cls, con, tag, s, e = _tlv(b, i)
        out.append((cls, con, tag, s, e))
        i = e
    return out


def _int(b: bytes, s: int, e: int) -> int:
    return int.from_bytes(b[s:e], "big", signed=True) if e > s else 0


def _auth_list(b: bytes, s: int, e: int) -> dict:
    """An AuthorizationList: {tag number: (start, end) of the explicit value}."""
    out = {}
    for cls, con, tag, cs, ce in _children(b, s, e):
        if cls == 2 and con:   # context-specific [tag] EXPLICIT
            inner = _children(b, cs, ce)
            if inner:
                out[tag] = inner[0]
    return out


def _root_of_trust(b: bytes, el) -> dict:
    cls, con, tag, s, e = el
    f = _children(b, s, e)
    if len(f) < 3:
        raise Bad("rootOfTrust")
    return {"verified_boot_key": b[f[0][3]:f[0][4]].hex(), "device_locked": b[f[1][3]:f[1][4]] not in (b"\x00", b""),
            "verified_boot_state": BOOT.get(_int(b, f[2][3], f[2][4]), "?")}


def _app_id(b: bytes, el) -> dict:
    cls, con, tag, s, e = el
    inner = b[s:e]   # OCTET STRING holding its own DER
    cls, con, tag, s2, e2 = _tlv(inner, 0)
    parts = _children(inner, s2, e2)
    packages, digests = [], []
    if parts:
        for _, _, _, ps, pe in _children(inner, parts[0][3], parts[0][4]):
            f = _children(inner, ps, pe)
            if len(f) >= 2:
                packages.append({"name": inner[f[0][3]:f[0][4]].decode("utf-8", "replace"), "version": _int(inner, f[1][3], f[1][4])})
    if len(parts) > 1:
        for _, _, _, ds, de in _children(inner, parts[1][3], parts[1][4]):
            digests.append(inner[ds:de].hex())
    return {"packages": packages, "digests": digests}


def key_description(ext_der: bytes) -> dict:
    """The attestation extension (its OCTET STRING content = KeyDescription SEQUENCE) as a dict."""
    b = ext_der
    cls, con, tag, s, e = _tlv(b, 0)
    f = _children(b, s, e)
    if len(f) < 8:
        raise Bad("KeyDescription: too few fields")
    d = {"attestation_version": _int(b, f[0][3], f[0][4]), "attestation_level": LEVELS.get(_int(b, f[1][3], f[1][4]), "?"),
         "keymaster_version": _int(b, f[2][3], f[2][4]), "keymaster_level": LEVELS.get(_int(b, f[3][3], f[3][4]), "?"),
         "challenge": b[f[4][3]:f[4][4]], "unique_id": b[f[5][3]:f[5][4]].hex()}
    sw, hw = _auth_list(b, f[6][3], f[6][4]), _auth_list(b, f[7][3], f[7][4])
    d["root_of_trust"] = _root_of_trust(b, hw[TAG_ROOT_OF_TRUST]) if TAG_ROOT_OF_TRUST in hw else (_root_of_trust(b, sw[TAG_ROOT_OF_TRUST]) if TAG_ROOT_OF_TRUST in sw else None)
    d["root_of_trust_in_hardware"] = TAG_ROOT_OF_TRUST in hw
    d["app"] = _app_id(b, sw[TAG_APP_ID]) if TAG_APP_ID in sw else (_app_id(b, hw[TAG_APP_ID]) if TAG_APP_ID in hw else None)
    return d


# ---------- the certificate chain ----------

_ROOTS = None


def load_roots(path: str = ROOTS_FILE) -> list:
    """Google's attestation roots, one by one: a root this cryptography build cannot read (the ML-DSA-87 root on the phones'
    cryptography 42: «Unsupported public key type») is skipped, never a reason to refuse every chain (16.12.2026: the
    Phone C's node answered «chain: ValueError» for a good chain because of it)."""
    global _ROOTS
    if _ROOTS is not None and path == ROOTS_FILE:
        return _ROOTS
    from cryptography import x509
    try:
        with open(path, "rb") as f:
            pem = f.read()
    except OSError:
        return []
    out = []
    for block in _split_pem(pem):
        try:
            out.append(x509.load_pem_x509_certificate(block))
        except Exception:   # noqa: BLE001 - an unreadable root is skipped
            continue
    if path == ROOTS_FILE:
        _ROOTS = out
    return out


def _split_pem(pem: bytes) -> list:
    out, cur = [], []
    for line in pem.splitlines():
        cur.append(line)
        if line.strip() == b"-----END CERTIFICATE-----":
            out.append(b"\n".join(cur) + b"\n")
            cur = []
    return out


def _spki(cert) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _is_ca(cert) -> bool:
    """BasicConstraints cA of a certificate (False without the extension), like attest_se._is_ca."""
    from cryptography import x509
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except Exception:   # noqa: BLE001 - no extension, or one this build cannot read: not a CA
        return False


def _signed_by(cert, issuer) -> bool:
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except Exception:   # noqa: BLE001 - any failure is a failure
        return False


def verify_chain(chain_der: list, roots: list):
    """leaf -> ... -> (a root or a certificate signed by a root). Returns the certificates (leaf first). Dates are not judged
    (attestation certificates in the field carry odd validity periods; the pinned roots are what counts)."""
    from cryptography import x509
    if not isinstance(chain_der, list) or not chain_der or len(chain_der) > CHAIN_MAX:
        raise Bad("chain: not a list, empty or too long")
    certs = []
    for der in chain_der:
        if not isinstance(der, (bytes, bytearray)) or len(der) > CERT_MAX:
            raise Bad("chain: a certificate is too big")
        try:
            certs.append(x509.load_der_x509_certificate(bytes(der)))
        except Exception as e:   # noqa: BLE001
            raise Bad(f"chain: not a certificate ({str(e)[:60]})") from e
    for a, b in zip(certs, certs[1:]):
        if not _signed_by(a, b):
            raise Bad("chain: a certificate is not signed by the next one")
    # Only the leaf may carry an attestation. A key the chip attested for an app can itself sign certificates: signed by
    # it, a made-up «leaf» carried any attestation (boot loader locked, the app's name, the challenge of any account), and
    # the attested key in certs[1] became its place, a new one per key, even from an unlocked phone (task 61b2).
    for c in certs[1:]:
        if any(e.oid.dotted_string == OID_ATTESTATION for e in c.extensions):
            raise Bad("chain: an attestation above the leaf (a key of an app signed it, not the chip)")
        if not _is_ca(c):   # every certificate above the leaf must be a CA (audit dc24; attest_se checks the same)
            raise Bad("chain: a certificate above the leaf is not a CA")
    if not roots:
        raise Bad("chain: no attestation roots readable on this device")
    last = certs[-1]
    last_key = _spki(last)
    for r in roots:
        try:
            if _spki(r) == last_key or _signed_by(last, r):
                return certs
        except Exception:   # noqa: BLE001 - a root this build cannot handle is skipped
            continue
    raise Bad("chain: does not end at a Google attestation root")


def read_leaf(certs) -> dict:
    """The attestation of the leaf (certs[0]) plus: `spki` = the leaf's public key (DER, hex; it signs the beacon messages
    of every round, mesh/rounds.py) and `place` = the CHIP's attestation key = the certificate that signed the leaf
    (A:<sha256 of its public key>). Audit 16.12.2026 K3 (task e6fa): up to 0.73 the place was the leaf key itself, so any
    app on a locked phone made any number of places with any number of keys. The chip signs every key it makes with ONE
    attestation key (per device with remote provisioning, per batch of at least 10,000 devices on older phones): every
    key of this chip, from any app, user profile or clone, lands on the same place, exactly like every account bound to
    one TPM shares the place T:<AK name> on a PC (mesh/places.py). Nobody decides which app counts (owner 16.12.2026
    17:26: no app signing key as a master key).
    Phones with REMOTE KEY PROVISIONING (Android 12 optional, 13 and newer always; Google's blog of March 2022) get a
    DIFFERENT attestation key for every app (and every user profile, by the app's uid), rotated about every two months:
    there this place is one per app installation, not per phone. So check_record counts a place only for a key the chip
    made for the app NAMED `APP_PACKAGE` (the chip writes the package names into the certificate): one install of that
    name per user profile, so a locked phone has as many places as it has user profiles (a handful), not as many as an
    attacker can rename apps. A name is no key: every fork keeps it, nobody holds it."""
    from cryptography import x509
    leaf = certs[0] if isinstance(certs, (list, tuple)) else certs
    try:
        ext = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier(OID_ATTESTATION))
    except Exception as e:   # noqa: BLE001
        raise Bad("no attestation extension in the key's certificate") from e
    raw = ext.value.value if hasattr(ext.value, "value") else ext.value.public_bytes()
    d = key_description(raw)
    d["spki"] = _spki(leaf).hex()
    issuer = certs[1] if isinstance(certs, (list, tuple)) and len(certs) > 1 else leaf
    d["place"] = PLACE + hashlib.sha256(_spki(issuer)).hexdigest()[:32]
    d["key_place"] = PLACE + hashlib.sha256(_spki(leaf)).hexdigest()[:32]   # the 0.73 place (the key alone), shown only
    return d


_REVOKED = None


def load_revoked(path: str = STATUS_FILE) -> dict:
    """{certificate serial (lower-case hex, no leading zeros): reason} from the bundled snapshot of Google's list."""
    global _REVOKED
    if _REVOKED is not None and path == STATUS_FILE:
        return _REVOKED
    out = {}
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        for serial, v in (d.get("entries") or {}).items():
            if isinstance(v, dict) and str(v.get("status", "REVOKED")).upper() != "VALID":
                out[str(serial).lower().lstrip("0") or "0"] = str(v.get("reason") or "REVOKED")
    except (OSError, ValueError):
        out = {}
    if path == STATUS_FILE:
        _REVOKED = out
    return out


def revoked_in(certs, revoked=None):
    """(serial, reason) of the first certificate of the chain on the revocation list, else None."""
    rev = load_revoked() if revoked is None else revoked
    if not rev:
        return None
    for c in certs if isinstance(certs, (list, tuple)) else [certs]:
        try:
            serial = format(int(c.serial_number), "x")
        except Exception:   # noqa: BLE001
            continue
        if serial in rev:
            return serial, rev[serial]
    return None


def verify_chip(spki_hex: str, text: bytes, sig_b64: str) -> bool:
    """A chip key's signature (ECDSA with SHA-256, DER; what Android's «SHA256withECDSA» gives) over `text`."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        key = serialization.load_der_public_key(bytes.fromhex(spki_hex))
        key.verify(base64.b64decode(sig_b64), text, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:   # noqa: BLE001 - any failure is a failure
        return False


# ---------- the signed record an account spreads ----------

def chain_hash(chain_b64: list) -> str:
    return hashlib.sha256(b"".join(base64.b64decode(c) for c in chain_b64)).hexdigest()


def record_text(r: dict) -> bytes:
    return b"BYTE-attest|" + canonical({k: r[k] for k in ("network", "account", "kind", "chain_hash", "t")})


def sign_record(key, network: str, chain_b64: list, t: int, kind: str = "android") -> dict:
    r = {"network": network, "account": key.id, "kind": kind, "chain": [str(c) for c in chain_b64],
         "chain_hash": chain_hash(chain_b64), "t": int(t)}
    r["sig"] = key.sign(record_text(r))
    return r


def check_record(r, network: str, roots=None, revoked_list=None, se_roots=None) -> dict:
    """Everything a node can check by itself. Returns {ok, place, own_place, level, locked, boot, app, why, leaf}; `ok`
    False = the record is refused (bad signature, bad chain, wrong challenge); `own_place` False with ok True = a valid
    attestation that gives no place (unlocked boot loader, software key), `why` says it."""
    if isinstance(r, dict) and r.get("kind") == "se":   # a secure element with a maker's chain (mesh/attest_se.py, task c5a4)
        from . import attest_se
        return attest_se.check_record(r, network, se_roots)
    try:
        if not (isinstance(r, dict) and r.get("network") == network and r.get("kind") == "android"
                and isinstance(r.get("account"), str) and len(r["account"]) == 64 and type(r.get("t")) is int
                and isinstance(r.get("chain"), list) and 1 <= len(r["chain"]) <= CHAIN_MAX
                and all(isinstance(c, str) and len(c) < CERT_MAX * 2 for c in r["chain"])):
            return {"ok": False, "why": "record: bad form"}
        if r.get("chain_hash") != chain_hash(r["chain"]):
            return {"ok": False, "why": "record: chain hash"}
        if not verify(r["account"], record_text(r), r.get("sig", "")):
            return {"ok": False, "why": "record: bad signature"}
        chain = [base64.b64decode(c) for c in r["chain"]]
        certs = verify_chain(chain, load_roots() if roots is None else roots)
        d = read_leaf(certs)
    except Bad as e:
        return {"ok": False, "why": str(e)}
    except Exception as e:   # noqa: BLE001 - a malformed chain is a refusal, never a crash
        return {"ok": False, "why": f"chain: {type(e).__name__}: {str(e)[:100]}"}
    if d["challenge"] != challenge(network, r["account"]):
        return {"ok": False, "why": "challenge: the key was not made for this account"}
    rot = d.get("root_of_trust") or {}
    level = d["attestation_level"]
    revoked = revoked_in(certs, revoked_list)
    if revoked:
        return {"ok": True, "place": d["place"], "key_place": d["key_place"], "spki": d["spki"], "level": level,
                "locked": bool(rot.get("device_locked")), "boot": rot.get("verified_boot_state"), "app": d.get("app"),
                "attestation_version": d["attestation_version"], "keymaster_level": d["keymaster_level"], "own_place": False,
                "revoked": revoked,
                "why": f"attestation certificate {revoked[0][:16]}… is on Google's revocation list ({revoked[1]}): a leaked key "
                       f"box, no place"}
    out = {"ok": True, "kind": "android", "place": d["place"], "key_place": d["key_place"], "spki": d["spki"], "level": level,
           "locked": bool(rot.get("device_locked")), "boot": rot.get("verified_boot_state"), "app": d.get("app"),
           "attestation_version": d["attestation_version"], "keymaster_level": d["keymaster_level"]}
    if level not in ("tee", "strongbox"):
        out.update(own_place=False, why="the key is attested in software only, not by a chip: no relay reward")
    elif not rot:
        out.update(own_place=False, why="no root of trust in the attestation: no relay reward")
    elif not d.get("root_of_trust_in_hardware"):
        # task 4de8 (G4): the software-enforced list is written by Android, not by the chip; on a changed system it says
        # «locked, verified» whatever the boot loader is. Only the chip's own list counts.
        out.update(own_place=False, why="the root of trust is not in the chip's own (hardware-enforced) list: no relay reward")
    elif not rot.get("device_locked") or rot.get("verified_boot_state") != "verified":
        out.update(own_place=False, why=f"boot loader unlocked ({rot.get('verified_boot_state')}): a changed system could make "
                                        f"any number of keys in this chip, so it gets no relay reward")
    elif {p.get("name") for p in (d.get("app") or {}).get("packages") or []} != {APP_PACKAGE}:
        names = ", ".join(str(p.get("name")) for p in (d.get("app") or {}).get("packages") or []) or "none"
        out.update(own_place=False, why=f"the chip made this key for another app ({names}): phones with remote key provisioning "
                                        f"give every app its own attestation key, so only the app named {APP_PACKAGE} holds "
                                        f"the place (one per user profile), no relay reward")
    else:
        out.update(own_place=True, why=f"{level}, boot loader locked, verified boot: own place")
    return out


# ---------- the node's book of attestations ----------

FUTURE_SKEW = 3600   # seconds a record may be dated ahead of this clock (as owndevices.FUTURE_SKEW)


class Book:
    """account -> checked record (the newest per account). Saved under data_dir/attest.json."""

    def __init__(self, network: str, path: str | None, roots=None, se_roots=None):
        self.network, self.path = network, path
        self.roots = roots
        self.se_roots = se_roots   # trusted secure element roots (tests); None = mesh/roots/se_roots.pem
        self.recs = {}     # account -> record
        self.checked = {}  # account -> check_record(...)
        self._load()

    def _load(self):
        if not self.path:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, ValueError):
            return
        for r in raw.get("recs", []) if isinstance(raw, dict) else []:
            self.take(r, save=False)

    def _save(self):
        if not self.path:
            return
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"recs": self.records()}, f)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def take(self, r, save=True) -> bool:
        """A record from the own app, from gossip or from disk: kept when valid and newer than what is held. True = new.
        A full place (PLACE_MAX accounts) takes a newer record only in place of its oldest; records without a place stay
        in memory only, NOPLACE_MAX of them (audit dc24)."""
        if not isinstance(r, dict) or type(r.get("t")) is not int or not isinstance(r.get("account"), str):
            return False   # the types first: a string «t» of a known account must not raise in the comparison below
        acc, t = r["account"], r["t"]
        if t > int(time.time()) + FUTURE_SKEW:
            return False   # security audit 6373: a record dated far ahead pushed every other phone of a batch out for good
        old = self.recs.get(acc)
        if old and old["t"] >= t:
            return False
        c = check_record(r, self.network, self.roots, se_roots=self.se_roots)
        if not c["ok"]:
            return False
        own = bool(c.get("own_place"))
        peers = [(self.recs[a]["t"], a) for a, x in self.checked.items()
                 if a != acc and bool(x.get("own_place")) == own and (not own or x.get("place") == c.get("place"))]
        if len(peers) >= (PLACE_MAX if own else NOPLACE_MAX):
            oldest = min(peers)
            if oldest[0] >= t:
                return False   # older than everything a full place holds
            self.recs.pop(oldest[1], None)
            self.checked.pop(oldest[1], None)
        self.recs[acc] = r
        self.checked[acc] = c
        if save and own:
            self._save()
        return True

    def records(self) -> list:
        """The records worth saving and gossiping: those with a place (a record without one is this node's knowledge only)."""
        return [r for a, r in self.recs.items() if self.checked.get(a, {}).get("own_place")]

    def place_of(self, account):
        c = self.checked.get(account)
        return c["place"] if c and c.get("own_place") else None

    def chip_key(self, account):
        """The leaf public key (DER hex) of an account with an own place: its beacon messages must carry this key's
        signature (mesh/rounds.py, audit K3), else None (no place, nothing to sign)."""
        c = self.checked.get(account)
        return c.get("spki") if c and c.get("own_place") else None

    def state(self, account) -> dict:
        c = self.checked.get(account)
        return {"have": bool(c), "own_place": bool(c and c.get("own_place")), "place": c["place"] if c else None,
                "kind": (c.get("kind") or "android") if c else None,
                "level": c["level"] if c else None, "locked": c["locked"] if c else None, "boot": c["boot"] if c else None,
                "why": c["why"] if c else None, "app": c["app"] if c else None, "t": self.recs[account]["t"] if c else None,
                "challenge": challenge(self.network, account).hex(), "devices": sum(1 for x in self.checked.values() if x.get("own_place"))}
