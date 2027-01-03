"""Secure element with a maker's certificate chain -> one place per chip (task c5a4, 22.12.2026; PROTOTYPE, not decided).

Why: The owner wants cheap devices (ESP32 class, Raspberry Pi Zero 2 W) as relays that hold a place in the round reward.
The place rule (owner 15.12.2026 23:39, 16.12. 13:52 and 17:55) says: a place is the chip's attestation key with the
maker's certificate chain, one place per chip, the chip signs the commit and the reveal of every round. A plain ESP32
has no maker's certificate. A Microchip ATECC608B-TNGTLS («Trust&GO», also the ATECC608C-TNGTLS and the ATECC608A in
the ESP32-WROOM-32SE) ships with a P-256 key in slot 0 that never leaves the chip and a DEVICE CERTIFICATE made by
Microchip for exactly this chip, signed by a Microchip SIGNER certificate, signed by the «Crypto Authentication Root
CA 002» (mesh/roots/se_roots.pem, copied from cryptoauthlib app/tng/tng_root_cert.c on 22.12.2026). That is the same
shape as the Android chain (mesh/attest.py): leaf = the chip's own key, above it the maker.

How it maps onto the place rule:
- Record {network, account, kind: "se", chain: [device cert, signer cert] (base64 DER), chain_hash, chip_sig, t, sig}:
  `sig` by the account key, `chip_sig` = the chip's ECDSA signature over attest.challenge(network, account): the chip
  binds itself to THIS account (the Android key carries the challenge inside its certificate; a factory certificate
  cannot, so the chip signs it instead). Nobody can bind a chip he does not hold, and a record copied from gossip
  cannot be re-bound to another account.
- The PLACE is the chip's own key: S:<sha256 of the device key> (there is no intermediate per device as on Android; the
  signer certificate covers a whole production lot, the device key is the chip). k accounts that bind the same chip
  land on the same place and share one lot (lottery), like k accounts on one TPM.
- The chip key must sign the beacon of EVERY round (mesh/rounds.py `chip` field, attest.verify_chip: ECDSA P-256 with
  SHA-256, DER, exactly what the ATECC608 gives once r||s is wrapped in DER). The place lives only while the chip
  answers; a chip taken off a device or a record collected once is worth nothing (audit K3 unchanged).

Honest limits (written where the place rule is explained, docs/SE-PLACE.md):
- The chip proves «a genuine Microchip secure element holds this key», NOT what runs on the host next to it and NOT
  that the host relays honestly: there is no boot state, no locked boot loader, no app name. One chip on an I2C bus
  of any computer is one place; eight chips behind an I2C multiplexer on one Raspberry Pi are eight places. The price
  of a place falls from a phone (about 50-100 USD) to a chip (about 1-3 USD plus a host). the owner's rule accepts chip
  farms («10 cheap chip phones = 10 places»); this module makes them much cheaper. His decision, not the code's.
- The device key signs external digests (TLS client authentication is what Trust&GO is made for), so a host can let
  the chip sign anything; the place rule relies on that and on nothing else.
- Revocation: Microchip publishes no public revocation list for Trust&GO device certificates; a chip is a place for
  the life of the chain (the root is valid until 2058, device certificates 28 years, dates are not judged, like Android).
"""
import base64
import hashlib
import os

from . import attest
from .crypto import canonical, verify

KIND = "se"
PLACE = "S:"
ROOTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "roots", "se_roots.pem")
CHAIN_MIN = 2            # the chip's certificate and the maker's signer certificate (the root may follow)
SIG_MAX = 160            # a DER ECDSA P-256 signature is at most 72 bytes; base64 of it well below this

_ROOTS = None


def load_roots(path: str = ROOTS_FILE) -> list:
    """The makers' roots this build trusts for secure elements (today: Microchip Crypto Authentication Root CA 002)."""
    global _ROOTS
    if _ROOTS is not None and path == ROOTS_FILE:
        return _ROOTS
    out = attest.load_roots(path)
    if path == ROOTS_FILE:
        _ROOTS = out
    return out


def record_text(r: dict) -> bytes:
    return b"BYTE-attest-se|" + canonical({k: r[k] for k in ("network", "account", "kind", "chain_hash", "chip_sig", "t")})


def sign_record(key, network: str, chain_b64: list, chip_sig_b64: str, t: int) -> dict:
    """The record an account spreads: its chip's chain, the chip's signature over the account's challenge, the account's
    signature over all of it."""
    r = {"network": network, "account": key.id, "kind": KIND, "chain": [str(c) for c in chain_b64],
         "chain_hash": attest.chain_hash(chain_b64), "chip_sig": str(chip_sig_b64), "t": int(t)}
    r["sig"] = key.sign(record_text(r))
    return r


def raw_to_der(sig64: bytes) -> bytes:
    """r||s (64 bytes, what the ATECC608 returns) -> DER ECDSA-Sig-Value (what attest.verify_chip checks)."""
    if len(sig64) != 64:
        raise ValueError("raw signature must be 64 bytes")
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    return encode_dss_signature(int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big"))


def _is_ca(cert) -> bool:
    from cryptography import x509
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def check_record(r, network: str, roots=None) -> dict:
    """Everything a node can check by itself: form, account signature, chain to a trusted maker's root, the chip's
    signature over this account's challenge. Returns {ok, kind, place, key_place, spki, level, why, own_place, ...}
    in the shape of attest.check_record, so attest.Book, rounds and the node need no second path."""
    try:
        if not (isinstance(r, dict) and r.get("network") == network and r.get("kind") == KIND
                and isinstance(r.get("account"), str) and len(r["account"]) == 64 and type(r.get("t")) is int
                and isinstance(r.get("chain"), list) and CHAIN_MIN <= len(r["chain"]) <= attest.CHAIN_MAX
                and all(isinstance(c, str) and len(c) < attest.CERT_MAX * 2 for c in r["chain"])
                and isinstance(r.get("chip_sig"), str) and 0 < len(r["chip_sig"]) <= SIG_MAX):
            return {"ok": False, "why": "record: bad form"}
        if r.get("chain_hash") != attest.chain_hash(r["chain"]):
            return {"ok": False, "why": "record: chain hash"}
        if not verify(r["account"], record_text(r), r.get("sig", "")):
            return {"ok": False, "why": "record: bad signature"}
        chain = [base64.b64decode(c) for c in r["chain"]]
        certs = attest.verify_chain(chain, load_roots() if roots is None else roots)
    except attest.Bad as e:
        return {"ok": False, "why": str(e).replace("Google attestation root", "trusted secure element root")}
    except Exception as e:   # noqa: BLE001 - a malformed chain is a refusal, never a crash
        return {"ok": False, "why": f"chain: {type(e).__name__}: {str(e)[:100]}"}
    device = certs[0]
    if _is_ca(device):
        return {"ok": False, "why": "chain: the first certificate is a CA, not a chip (nobody holds a signer's key)"}
    if len(certs) < 2 or not _is_ca(certs[1]):
        return {"ok": False, "why": "chain: the chip's certificate must be signed by the maker's signer CA"}
    spki = attest._spki(device)
    spki_hex = spki.hex()
    if not attest.verify_chip(spki_hex, attest.challenge(network, r["account"]), r["chip_sig"]):
        return {"ok": False, "why": "chip signature: the chip did not sign this account's challenge"}
    place = PLACE + hashlib.sha256(spki).hexdigest()[:32]
    try:
        maker = ", ".join(a.value for a in certs[-1].subject if a.oid.dotted_string == "2.5.4.10") or "?"
        signer = ", ".join(a.value for a in certs[1].subject if a.oid.dotted_string == "2.5.4.3") or "?"
    except Exception:   # noqa: BLE001
        maker, signer = "?", "?"
    return {"ok": True, "kind": KIND, "place": place, "key_place": place, "spki": spki_hex, "level": "secure-element",
            "locked": None, "boot": None, "app": None, "attestation_version": None, "keymaster_level": None,
            "maker": maker, "signer": signer, "own_place": True,
            "why": f"secure element of {maker} ({signer}): own place; the chip proves itself, not the host beside it"}


def classify_chain(chain_b64, roots=None) -> dict:
    """What kind of chain is this chip carrying? A diagnostic for a new board (ESP32-WROOM-32SE, task 110b), never a
    place decision (check_record decides). kind: «maker» (ends in a trusted root: a Trust&GO part), «self-signed»
    (the top certificate signed itself: a TrustCustom chip someone provisioned, the signer is the owner's own),
    «unknown-root» (a chain to a CA this build does not trust), «bad» (not parseable / fewer than two certificates).
    A self-signed or unknown chain is no proof of anything: anybody can make such a chain for a chip bought blank."""
    from cryptography import x509
    try:
        certs = [x509.load_der_x509_certificate(base64.b64decode(c)) for c in chain_b64]
        if len(certs) < 2:
            return {"kind": "bad", "why": "fewer than two certificates"}
        top = certs[-1]
        cn = lambda c: next((a.value for a in c.subject if a.oid.dotted_string == "2.5.4.3"), "?")   # noqa: E731
        info = {"device": cn(certs[0]), "signer": cn(certs[1]), "top": cn(top), "length": len(certs)}
        try:
            attest.verify_chain([base64.b64decode(c) for c in chain_b64], load_roots() if roots is None else roots)
            return dict(info, kind="maker", why="chain ends in a trusted maker root")
        except attest.Bad:
            pass
        if top.issuer == top.subject:
            return dict(info, kind="self-signed", why="the top certificate signed itself and is not a trusted root: a blank/custom chip provisioned by its owner, no maker proof")
        return dict(info, kind="unknown-root", why="the chain ends in a CA this build does not trust")
    except Exception as e:   # noqa: BLE001
        return {"kind": "bad", "why": f"{type(e).__name__}: {str(e)[:100]}"}
