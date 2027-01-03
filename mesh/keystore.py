"""Keys at rest (owner 14.12.2026 10:43, analysis of 14.12. «key loss/theft: weak»): `keys.json` held the
node key, the sealing key and the ACCOUNT key as plain hex; whoever could read the data folder (a backup, a cloud sync, a
second program of the same user, a copied phone) owned the account.

Now the file holds only public ids in the clear and the three secret seeds inside one encrypted blob. Nothing home-made:
ChaCha20-Poly1305 for the blob, the blob key from one of these schemes, strongest available first:

- `pass`     a passphrase (`BYTE_KEYS_PASSPHRASE` in the environment or `cfg["keys_passphrase_file"]`), scrypt
             (n=2^15, r=8, p=1) -> key. Portable: the file can move to another device with the passphrase.
- `dpapi`    Windows: the blob key is wrapped by DPAPI for this Windows user (CryptProtectData, same as the 12 words of
             the desktop app, byte-app platforms/desktop/src/secret.rs). Another user or another PC cannot open it.
- `machine`  elsewhere: the blob key is derived (scrypt) from a device secret: /etc/machine-id when it exists, otherwise a
             random secret in `~/.config/byte/device.key` (0600), outside the data folder. Protects the data folder when
             it is copied off the device (backup, sync); not against root on the same device. Honest about that in
             `at_rest`. On Android (no machine-id, HOME = the app's private files folder) the device key lies in the same
             app sandbox as the data: the protection there is the sandbox itself (allowBackup off), a rooted phone or a
             full copy of the sandbox opens the account. A key wrapped by the Android keystore is the open follow-up
             (wallet audit 22.12.2026, task eedf).
- `plain`    only when `cfg["keys_at_rest"] == "plain"` asks for it (tests of other repositories, debugging). The node
             prints a warning at start (`Node._load_keys`).

An old plain file is read once and rewritten encrypted (migration); the desktop app still writes new profiles plain
(platforms/desktop/src/profiles.rs write_keys), the node encrypts them at its first start. The public ids `node_id`,
`account_id`, `x_pub` stay readable for the profile list. Losing the Windows user profile or the device secret without the
12 words means losing the account: that is the «purse gone = money gone» decision of 11.12. (OWNER-ENTSCHEIDE.md), and
the 12 words of the desktop app are the backup.

Format (version 2):
{"v": 2, "at_rest": "dpapi", "node_id": <hex>, "account_id": <hex>, "x_pub": <hex>,
 "kdf": {...scheme parameters...}, "nonce": <hex 12>, "blob": <hex>}
blob = ChaCha20-Poly1305(key, nonce, canonical({"node","x","account"}), aad = "BYTE-keys-v2|" + at_rest)
"""
import hashlib
import json
import os
import sys
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .crypto import SigningKey, Sealer, canonical

FIELDS = ("node", "x", "account")
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
DEVICE_KEY = os.path.join(os.path.expanduser("~"), ".config", "byte", "device.key")


class KeyStoreError(Exception):
    pass


# --- DPAPI (Windows) ---

def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    import ctypes.wintypes as wt

    class Blob(ctypes.Structure):
        _fields_ = [("len", wt.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]

    buf = ctypes.create_string_buffer(data, len(data))
    inp = Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
    out = Blob()
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    # flag 1 = CRYPTPROTECT_UI_FORBIDDEN: never a prompt; the blob opens only for this Windows user
    ok = fn(ctypes.byref(inp), None, None, None, None, 1, ctypes.byref(out))
    if not ok or not out.data:
        raise KeyStoreError("DPAPI refused (another Windows user, or a damaged profile)")
    try:
        return ctypes.string_at(out.data, out.len)
    finally:
        kernel32.LocalFree(out.data)


# --- schemes ---

def _passphrase(cfg: dict):
    p = os.environ.get("BYTE_KEYS_PASSPHRASE")
    if p:
        return p.encode()
    f = (cfg or {}).get("keys_passphrase_file")
    if f and os.path.exists(f):
        with open(f, "rb") as fh:
            return fh.read().strip()
    return None


def _device_secret() -> bytes:
    mid = "/etc/machine-id"
    if os.path.exists(mid):
        with open(mid, "rb") as f:
            s = f.read().strip()
        if len(s) >= 16:
            return b"machine-id|" + s
    p = DEVICE_KEY
    if not os.path.exists(p):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "wb") as f:
            f.write(os.urandom(32))
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    with open(p, "rb") as f:
        return b"device-key|" + f.read()


def _scrypt(secret: bytes, salt: bytes) -> bytes:
    # 2^15 * 8 * 128 = 32 MiB of work memory: above OpenSSL's default cap, so the cap is raised explicitly
    return hashlib.scrypt(secret, salt=salt, n=SCRYPT["n"], r=SCRYPT["r"], p=SCRYPT["p"], dklen=32, maxmem=128 * 1024 * 1024)


def choose_scheme(cfg: dict | None) -> str:
    cfg = cfg or {}
    if cfg.get("keys_at_rest") == "plain":
        return "plain"
    if _passphrase(cfg) is not None:
        return "pass"
    if sys.platform == "win32":
        return "dpapi"
    return "machine"


def _key_for(scheme: str, kdf: dict | None, cfg: dict | None, create: bool):
    """(blob key, kdf parameters to store). create = make fresh salts / wrapped keys."""
    if scheme == "pass":
        p = _passphrase(cfg or {})
        if p is None:
            raise KeyStoreError("keys are protected by a passphrase: set BYTE_KEYS_PASSPHRASE or keys_passphrase_file")
        salt = os.urandom(16) if create else bytes.fromhex(kdf["salt"])
        return _scrypt(p, salt), {"kdf": "scrypt", "salt": salt.hex(), **SCRYPT}
    if scheme == "dpapi":
        if create:
            k = os.urandom(32)
            return k, {"kdf": "dpapi", "wrapped": _dpapi(k, True).hex()}
        return _dpapi(bytes.fromhex(kdf["wrapped"]), False), kdf
    if scheme == "machine":
        salt = os.urandom(16) if create else bytes.fromhex(kdf["salt"])
        return _scrypt(_device_secret(), salt), {"kdf": "scrypt-device", "salt": salt.hex(), **SCRYPT}
    raise KeyStoreError(f"unknown scheme {scheme!r}")


# --- file format ---

def _seeds_of(keys: dict) -> dict:
    return {"node": keys["node"].raw().hex(), "x": keys["x"].raw().hex(), "account": keys["account"].raw().hex()}


def _public(keys: dict) -> dict:
    return {"node_id": keys["node"].id, "account_id": keys["account"].id, "x_pub": keys["x"].pub}


def _objects(seeds: dict) -> dict:
    return {"node": SigningKey(bytes.fromhex(seeds["node"])), "x": Sealer(bytes.fromhex(seeds["x"])),
            "account": SigningKey(bytes.fromhex(seeds["account"]))}


def encode(keys: dict, scheme: str, cfg: dict | None = None) -> dict:
    """The file content for these key objects under `scheme`."""
    seeds = _seeds_of(keys)
    if scheme == "plain":
        return {"v": 2, "at_rest": "plain", **_public(keys), **seeds}
    k, kdf = _key_for(scheme, None, cfg, create=True)
    nonce = os.urandom(12)
    blob = ChaCha20Poly1305(k).encrypt(nonce, canonical(seeds), b"BYTE-keys-v2|" + scheme.encode())
    return {"v": 2, "at_rest": scheme, **_public(keys), "kdf": kdf, "nonce": nonce.hex(), "blob": blob.hex()}


def decode(d: dict, cfg: dict | None = None) -> tuple:
    """(key objects, scheme the file was stored with). Raises KeyStoreError when it cannot be opened here."""
    if not isinstance(d, dict):
        raise KeyStoreError("keys.json is not an object")
    if d.get("v") != 2:   # the old plain file: three hex seeds
        if all(isinstance(d.get(f), str) for f in FIELDS):
            return _objects({f: d[f] for f in FIELDS}), "plain-v1"
        raise KeyStoreError("keys.json has an unknown format")
    scheme = d.get("at_rest")
    if scheme == "plain":
        return _objects({f: d[f] for f in FIELDS}), "plain"
    k, _ = _key_for(scheme, d.get("kdf") or {}, cfg, create=False)
    try:
        plain = ChaCha20Poly1305(k).decrypt(bytes.fromhex(d["nonce"]), bytes.fromhex(d["blob"]),
                                            b"BYTE-keys-v2|" + str(scheme).encode())
    except (InvalidTag, ValueError, KeyError, TypeError) as e:
        raise KeyStoreError("keys.json cannot be opened here (wrong passphrase, another user or device)") from e
    seeds = json.loads(plain)
    keys = _objects(seeds)
    if _public(keys) != {k2: d.get(k2) for k2 in ("node_id", "account_id", "x_pub")}:
        raise KeyStoreError("keys.json: public ids do not match the keys inside")
    return keys, scheme


def public_ids(path: str) -> dict | None:
    """What anybody may read without opening the blob: node_id, account_id, x_pub (None if the file is old or missing)."""
    if not os.path.exists(path):
        return None
    with open(path) as f:
        d = json.load(f)
    if isinstance(d, dict) and d.get("v") == 2:
        return {k: d.get(k) for k in ("node_id", "account_id", "x_pub")}
    return None


def write_private(path: str, text: str, retries: int = 5):
    """Writes a file only its owner may read (0600): via a temporary file opened with that mode (and chmod, in case it
    already existed), then os.replace. For everything that holds a secret: keys.json, config.json (the app token, the
    join key), apps.json (every app's token), own-devices.json, p2p.json (the group secret); until 0.116 only keys.json
    was private, the rest was world-readable on Linux/VPS (API audit 25.12.2026, task dc24). On Windows the mode means
    nothing (ACLs rule); the write itself is the same. A reader or virus scanner holding the file a moment (Windows,
    WinError 32) is retried a few times."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    for i in range(retries):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if i == retries - 1:
                raise
            time.sleep(0.05 * (i + 1))


def write(path: str, keys: dict, scheme: str, cfg: dict | None = None):
    write_private(path, json.dumps(encode(keys, scheme, cfg)))


def load_or_create(path: str, cfg: dict | None = None) -> tuple:
    """Key objects {node, x, account} and the scheme they rest under now. A missing file is created, an old plain file
    (or one of another scheme than the configured one) is rewritten under `choose_scheme(cfg)`; a file that cannot be
    opened here is left untouched and raises KeyStoreError (never overwrite keys we cannot read)."""
    want = choose_scheme(cfg)
    if os.path.exists(path):
        with open(path) as f:
            d = json.load(f)
        keys, have = decode(d, cfg)
        if have != want and not (have == "plain" and want == "plain"):
            write(path, keys, want, cfg)
            return keys, want
        return keys, have
    keys = {"node": SigningKey(), "x": Sealer(), "account": SigningKey()}
    write(path, keys, want, cfg)
    return keys, want
