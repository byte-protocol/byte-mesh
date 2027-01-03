"""Words for the account key: the backup of a wallet in plain words, the same on every platform (task 4616, 24.12.2026).

12 words = BIP39 (English list, 128 random bits + 4 check bits), exactly as the desktop shell makes them (byte-app
platforms/desktop/src/words.rs): words -> BIP39 seed (PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic", no passphrase)
-> SLIP-0010 ed25519 master key = the account seed (32 bytes). The same 12 words give the same account everywhere.

24 words = the account seed itself as the BIP39 entropy (256 bits + 8 check bits). Every account that already exists
(a random key made by the node, as on every phone until now) has its 24 words from the first second: nothing new is
stored, the words ARE the seed. A desktop profile with 12 words also has these 24 words (both lead to the same key).

The node hands the words only to the owner's own interface (`GET /api/account/words`, mesh/apps.py OWNER_ONLY) and
never writes them into a log, an event or the diagnosis folder. Restoring (`POST /api/account/restore`) replaces the
account key in keys.json (mesh/keystore.py, same scheme at rest) and lets the node restart.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time

from . import keystore
from .crypto import SigningKey

_LIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bip39-english.txt")
_LIST: list[str] | None = None
_INDEX: dict[str, int] = {}
COUNTS = (12, 24)   # 12 = BIP39 account words of the desktop, 24 = the raw account seed


def wordlist() -> list[str]:
    global _LIST
    if _LIST is None:
        with open(_LIST_FILE, encoding="utf-8") as f:
            _LIST = [w.strip() for w in f if w.strip()]
        if len(_LIST) != 2048:
            raise RuntimeError("bip39-english.txt must hold 2048 words")
        _INDEX.update({w: i for i, w in enumerate(_LIST)})
    return _LIST


def _bits(data: bytes) -> list[int]:
    return [(b >> i) & 1 for b in data for i in range(7, -1, -1)]


def from_entropy(e: bytes) -> list[str]:
    """16 bytes -> 12 words, 32 bytes -> 24 words (checksum = the first len/32 bits of SHA-256 of the entropy)."""
    if len(e) not in (16, 32):
        raise ValueError("entropy must be 16 or 32 bytes")
    lst = wordlist()
    bits = _bits(e) + _bits(hashlib.sha256(e).digest())[:len(e) * 8 // 32]
    return [lst[int("".join(map(str, bits[i:i + 11])), 2)] for i in range(0, len(bits), 11)]


def split(text) -> list[str]:
    """Typed or pasted text -> words (any case, any separators, numbers like «1.» drop out), as words.rs split."""
    out, cur = [], []
    for ch in str(text or "").lower():
        if "a" <= ch <= "z":
            cur.append(ch)
        elif cur:
            out.append("".join(cur))
            cur = []
    if cur:
        out.append("".join(cur))
    return out


def check(words: list[str]) -> bytes:
    """The entropy of 12 or 24 valid words. ValueError with a plain sentence otherwise (which word is missing or wrong,
    never what it was compared against), the same texts as the desktop shell."""
    n = len(words)
    want = 24 if n > 12 else 12
    if n not in COUNTS:
        raise ValueError(f"{n} of {want} words")
    wordlist()
    bits: list[int] = []
    for i, w in enumerate(words):
        k = _INDEX.get(w)
        if k is None:
            raise ValueError(f"Word {i + 1} is not on the list")
        bits.extend((k >> j) & 1 for j in range(10, -1, -1))
    ent_bits = n * 11 * 32 // 33
    e = bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, ent_bits, 8))
    cs = _bits(hashlib.sha256(e).digest())[:ent_bits // 32]
    if cs != bits[ent_bits:]:
        raise ValueError("These words do not fit together. Check the order and each word.")
    return e


def bip39_seed(words: list[str]) -> bytes:
    """BIP39 seed (64 bytes) of the words, no passphrase."""
    return hashlib.pbkdf2_hmac("sha512", " ".join(words).encode(), b"mnemonic", 2048, 64)


def slip10_master(seed: bytes) -> bytes:
    """SLIP-0010 ed25519 master key: the first 32 bytes of HMAC-SHA512("ed25519 seed", seed)."""
    return hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()[:32]


def account_seed(words: list[str]) -> bytes:
    """The account key (ed25519 seed, 32 bytes) of 12 words (desktop derivation) or 24 words (the seed itself)."""
    e = check(words)
    return slip10_master(bip39_seed(words)) if len(words) == 12 else e


def words_of_seed(seed: bytes) -> list[str]:
    """The 24 words of an account seed (any account, also one made at random)."""
    if len(seed) != 32:
        raise ValueError("an account seed has 32 bytes")
    return from_entropy(seed)


def generate() -> list[str]:
    """12 fresh words (a new account, as the desktop makes them)."""
    return from_entropy(os.urandom(16))


# ---------- the node's side (node.py hands the requests here) ----------

def account_words(node) -> dict:
    """GET /api/account/words: the 24 words of this device's account. Owner only; never logged."""
    return {"words": words_of_seed(node.account.raw()), "count": 24, "account": node.account.id}


def restore(node, d: dict) -> dict:
    """POST /api/account/restore {words, confirm?}: without confirm the preview (which account comes back, is it the one
    already here); with confirm the account key of keys.json is replaced (same scheme at rest) and the node restarts,
    the watchdog of the app (Android NodeRunner, desktop node_watchdog) starts it again with the restored account."""
    w = split((d or {}).get("words", ""))
    try:
        seed = account_seed(w)
    except ValueError as e:
        return {"ok": False, "text": str(e), "n": len(w), "count": 24 if len(w) > 12 else 12}
    key = SigningKey(seed)
    same = key.id == node.account.id
    out = {"ok": True, "account": key.id, "count": len(w), "same": same}
    if not (d or {}).get("confirm"):
        return out
    if same:
        return dict(out, restored=False, text="This account is already on this device.")
    path = os.path.join(node.data_dir, "keys.json")
    scheme = node.keys_at_rest if node.keys_at_rest not in ("plain-v1",) else keystore.choose_scheme(node.cfg)
    keystore.write(path, {"node": node.signing_key, "x": node.sealer, "account": key}, scheme, node.cfg)
    try:   # the restarted node signs nothing from this account before its first sync (node.RESTORE_SYNC, run 26)
        with open(os.path.join(node.data_dir, "restore_sync.json"), "w", encoding="utf-8") as f:
            json.dump({"account": key.id, "t": int(time.time())}, f)
    except OSError:
        pass
    node.event("account", "Account restored from its words: the node restarts with it")
    try:
        node.save_ledger()
    except Exception:   # noqa: BLE001 - the keys are written, the restart must happen anyway
        pass
    _restart(node)
    return dict(out, restored=True)


def _restart(node, delay: float = 0.7):
    """Leave the process after the reply went out; the app's watchdog starts the node again (tests replace this)."""
    threading.Timer(delay, lambda: os._exit(0)).start()
