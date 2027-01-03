"""Keys and envelopes, after byte/src/crypto.rs: Ed25519 for signing, X25519 + HKDF-SHA256 + ChaCha20-Poly1305
for sealing. There is no home-made cryptography here, only the building blocks from `cryptography`."""
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw


class CryptoError(Exception):
    pass


def sha(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(4, "big") + p)
    return h.digest()


def canonical(obj) -> bytes:
    """The one byte form of a JSON value that is signed and hashed. Raises ValueError for what cannot have one: a lone
    surrogate (UnicodeEncodeError is a ValueError) or a value nested deeper than the interpreter walks (RecursionError
    from the network would otherwise escape every `except ValueError` of the checkers; fuzzing 29.12.2026, R10)."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    except RecursionError as e:
        raise ValueError("canonical: nested too deep") from e


def hkdf(secret: bytes, info: bytes, length=32) -> bytes:
    return HKDF(hashes.SHA256(), length, None, info).derive(secret)


class SigningKey:
    """Ed25519 signing key; id = public key (hex)."""

    def __init__(self, raw: bytes | None = None):
        self._k = Ed25519PrivateKey.from_private_bytes(raw) if raw else Ed25519PrivateKey.generate()
        self.id = self._k.public_key().public_bytes(*RAW).hex()

    def raw(self) -> bytes:
        return self._k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())

    def sign(self, data: bytes) -> str:
        return self._k.sign(data).hex()


def verify(id_hex: str, data: bytes, sig_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(id_hex)).verify(bytes.fromhex(sig_hex), data)
        return True
    except (InvalidSignature, ValueError):
        return False


class Sealer:
    """X25519 key of a node, used to open onion layers."""

    def __init__(self, raw: bytes | None = None):
        self._k = X25519PrivateKey.from_private_bytes(raw) if raw else X25519PrivateKey.generate()
        self.pub = self._k.public_key().public_bytes(*RAW).hex()

    def raw(self) -> bytes:
        return self._k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())

    def open(self, envelope: bytes, purpose: bytes) -> bytes:
        """Envelope = one-time public key (32) + ciphertext. Only the owner of this key can open it."""
        if len(envelope) < 48:
            raise CryptoError("envelope too short")
        eph = envelope[:32]
        try:
            secret = self._k.exchange(X25519PublicKey.from_public_bytes(eph))
        except ValueError as e:   # a point of small order (all-zero secret): a tampered envelope, never a ValueError
            raise CryptoError("envelope key invalid") from e
        k = hkdf(secret, b"BYTE-envelope|" + purpose + eph + bytes.fromhex(self.pub))
        try:
            return ChaCha20Poly1305(k).decrypt(b"\0" * 12, envelope[32:], purpose)
        except InvalidTag as e:
            raise CryptoError("envelope not for me or tampered with") from e


def seal(to_pub_hex: str, plaintext: bytes, purpose: bytes) -> bytes:
    """Seals for exactly one recipient (one-time X25519 key per envelope)."""
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(*RAW)
    secret = eph.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(to_pub_hex)))
    k = hkdf(secret, b"BYTE-envelope|" + purpose + eph_pub + bytes.fromhex(to_pub_hex))
    return eph_pub + ChaCha20Poly1305(k).encrypt(b"\0" * 12, plaintext, purpose)


def sym_encrypt(k: bytes, nr: int, data: bytes, purpose: bytes) -> bytes:
    return ChaCha20Poly1305(k).encrypt(nr.to_bytes(12, "big"), data, purpose)


def sym_decrypt(k: bytes, nr: int, data: bytes, purpose: bytes) -> bytes:
    try:
        return ChaCha20Poly1305(k).decrypt(nr.to_bytes(12, "big"), data, purpose)
    except InvalidTag as e:
        raise CryptoError("part tampered with") from e


def random_bytes(n=16) -> bytes:
    return os.urandom(n)
