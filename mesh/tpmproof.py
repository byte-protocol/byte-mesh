"""Offline check of a TPM note spend (BYTE-NOTE1, chip "tpm"): pure Python, runs on every device, no TPM needed.

Why a TPM note can be spent only once: the note is bound to one value v of a hardware counter in the payer's TPM
(NV counter index). The spend is the sequence Hash(transfer text), NV_Read(counter) = v-1, NV_Increment(counter), run
in one EXCLUSIVE audit session: the TPM itself attests (signed by its attestation key, GetSessionAuditDigest) that no
other command ran anywhere in the TPM in between. So exactly this increment produced v, and it was bound to this one
text. (Read before increment: if another program uses the TPM in between, the increment is refused with
TPM_RC_EXCLUSIVE before it runs, and the note is not lost.)
A TPM counter never goes back (not by restoring files, not by deleting and re-creating the index: a new counter starts
at the highest value the TPM ever had), so v comes up exactly once in the life of the chip, and with it one text.

The attestation key (AK) is a restricted signing key: the TPM signs with it only data it produced itself
(TPM2_Sign refuses digests that start like an attestation), so no software can forge an attestation with it.
That the AK sits in a real TPM is shown by the EK credential activation (make_credential below): only the TPM whose
endorsement key is in the manufacturer's EK certificate can recover the secret bound to the AK name.
"""
import base64
import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
try:
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:
    from cryptography.hazmat.primitives.ciphers.modes import CFB

CC_HASH, CC_NV_INCREMENT, CC_NV_READ = 0x17D, 0x134, 0x14E
TPM_GENERATED = 0xFF544347
ST_ATTEST_SESSION_AUDIT = 0x8016
ALG_SHA256, ALG_ECC, ALG_ECDSA, ALG_NULL = 0x000B, 0x0023, 0x0018, 0x0010
RH_NULL = 0x40000007
# object attributes the AK must have: fixedTPM, fixedParent, sensitiveDataOrigin, restricted, sign
AK_NEEDS = 0x2 | 0x10 | 0x20 | 0x10000 | 0x40000
# NV attributes the counter must have: TPM_NT_COUNTER and TPMA_NV_WRITTEN; never TPMA_NV_PLATFORMCREATE
NT_MASK, NT_COUNTER, NV_WRITTEN = 0xF0, 0x10, 1 << 29


class Bad(Exception):
    pass


def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def b2(b: bytes): return u16(len(b)) + b
def sha256(b: bytes) -> bytes: return hashlib.sha256(b).digest()


class R:
    """Reader over TPM big-endian structures."""
    def __init__(self, b: bytes, i=0):
        self.b, self.i = b, i

    def take(self, n):
        if self.i + n > len(self.b):
            raise Bad("structure too short")
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack(">H", self.take(2))[0]
    def u32(self): return struct.unpack(">I", self.take(4))[0]
    def u64(self): return struct.unpack(">Q", self.take(8))[0]
    def b2(self): return self.take(self.u16())


# ---------- public areas ----------
def parse_ecc_public(pub: bytes) -> dict:
    """TPMT_PUBLIC of an ECC key (without the TPM2B size)."""
    r = R(pub)
    typ, name_alg, attrs = r.u16(), r.u16(), r.u32()
    policy = r.b2()
    if typ != ALG_ECC:
        raise Bad("AK is not an ECC key")
    sym = r.u16()
    if sym != ALG_NULL:
        r.u16(), r.u16()
    scheme = r.u16()
    scheme_hash = r.u16() if scheme != ALG_NULL else None
    curve = r.u16()
    kdf = r.u16()
    if kdf != ALG_NULL:
        r.u16()
    x, y = r.b2(), r.b2()
    if r.i != len(pub):
        raise Bad("AK public area has trailing bytes")
    return {"name_alg": name_alg, "attrs": attrs, "policy": policy, "scheme": scheme, "scheme_hash": scheme_hash,
            "curve": curve, "x": x, "y": y}


def name_of(public_area: bytes) -> bytes:
    """TPM name = nameAlg || H(public area), for objects and NV indices alike (SHA-256 only here)."""
    return u16(ALG_SHA256) + sha256(public_area)


def parse_nv_public(pub: bytes) -> dict:
    r = R(pub)
    d = {"index": r.u32(), "name_alg": r.u16(), "attrs": r.u32(), "policy": r.b2(), "size": r.u16()}
    if r.i != len(pub):
        raise Bad("counter public area has trailing bytes")
    return d


def ak_key(ak_public: bytes) -> ec.EllipticCurvePublicKey:
    p = parse_ecc_public(ak_public)
    if p["attrs"] != AK_NEEDS | 0x40:   # exactly the AK template: + userWithAuth, nothing else (one encoding per key)
        raise Bad("AK is not a restricted, TPM-bound signing key")
    if len(p["x"]) != 32 or len(p["y"]) != 32:
        raise Bad("AK point not in its 32-byte form")
    if p["curve"] != 0x0003 or p["scheme"] != ALG_ECDSA or p["scheme_hash"] != ALG_SHA256 or p["name_alg"] != ALG_SHA256:
        raise Bad("AK is not ECDSA P-256 / SHA-256")
    if p["policy"]:
        raise Bad("AK must not carry a policy")
    try:
        return ec.EllipticCurvePublicNumbers(int.from_bytes(p["x"], "big"), int.from_bytes(p["y"], "big"),
                                             ec.SECP256R1()).public_key()
    except ValueError as e:
        raise Bad(f"AK point invalid: {e}") from e


# ---------- the audited sequence ----------
def spend_sequence(text_hash: bytes, counter_name: bytes, value: int) -> list:
    """(cpHash, rpHash) of Hash(text_hash) -> NV_Read(8 bytes) = value-1 -> NV_Increment, as the TPM computes them."""
    hash_params = b2(text_hash) + u16(ALG_SHA256) + u32(RH_NULL)
    # Hash response: outHash, validation ticket (tag TPM_ST_HASHCHECK, hierarchy NULL, empty digest)
    hash_resp = b2(sha256(text_hash)) + u16(0x8024) + u32(RH_NULL) + b2(b"")
    inc_cp = u32(CC_NV_INCREMENT) + counter_name + counter_name
    read_cp = u32(CC_NV_READ) + counter_name + counter_name + u16(8) + u16(0)
    return [
        (sha256(u32(CC_HASH) + hash_params), sha256(u32(0) + u32(CC_HASH) + hash_resp)),
        (sha256(read_cp), sha256(u32(0) + u32(CC_NV_READ) + b2(struct.pack(">Q", value - 1)))),
        (sha256(inc_cp), sha256(u32(0) + u32(CC_NV_INCREMENT))),
    ]


def audit_digest(seq: list) -> bytes:
    d = b"\x00" * 32
    for cp, rp in seq:
        d = sha256(d + cp + rp)
    return d


def parse_attest(attest: bytes) -> dict:
    r = R(attest)
    if r.u32() != TPM_GENERATED:
        raise Bad("attestation not produced by a TPM")
    if r.u16() != ST_ATTEST_SESSION_AUDIT:
        raise Bad("not a session audit attestation")
    d = {"signer": r.b2(), "extra": r.b2(), "clock": r.u64(), "reset": r.u32(), "restart": r.u32(), "safe": r.u8(),
         "firmware": r.u64(), "exclusive": r.u8(), "digest": r.b2()}
    if r.i != len(attest):
        raise Bad("attestation has trailing bytes")
    return d


def parse_signature(sig: bytes):
    r = R(sig)
    if r.u16() != ALG_ECDSA or r.u16() != ALG_SHA256:
        raise Bad("signature is not ECDSA/SHA-256")
    rr, ss = r.b2(), r.b2()
    if r.i != len(sig):
        raise Bad("signature has trailing bytes")
    return encode_dss_signature(int.from_bytes(rr, "big"), int.from_bytes(ss, "big"))


def check_counter(counter_public: bytes):
    nv = parse_nv_public(counter_public)
    if nv["attrs"] & NT_MASK != NT_COUNTER or not nv["attrs"] & NV_WRITTEN or nv["name_alg"] != ALG_SHA256:
        raise Bad("bound index is not a TPM hardware counter")
    if nv["attrs"] & (1 << 30):
        raise Bad("platform counter not accepted")
    return nv


def verify_spend(proof: dict, text: bytes, ak_public: bytes, counter_public: bytes, value: int) -> dict:
    """proof = {"attest": b64, "sig": b64}. Raises Bad unless the TPM with this AK attests that the increment which
    produced `value` on this counter ran in one exclusive sequence right after hashing `text`."""
    if not isinstance(proof, dict) or not isinstance(proof.get("attest"), str) or not isinstance(proof.get("sig"), str):
        raise Bad("proof is not {attest, sig}")
    try:
        attest, sig = base64.b64decode(proof["attest"], validate=True), base64.b64decode(proof["sig"], validate=True)
    except (ValueError, TypeError) as e:   # binascii.Error is a ValueError
        raise Bad("proof is not base64") from e
    ak = ak_key(ak_public)
    try:
        ak.verify(parse_signature(sig), attest, ec.ECDSA(hashes.SHA256()))
    except Exception as e:
        raise Bad(f"attestation signature invalid: {e}") from e
    a = parse_attest(attest)
    if a["signer"] and a["signer"][:2] != u16(ALG_SHA256):
        raise Bad("signer name malformed")
    if not a["exclusive"]:
        raise Bad("sequence was not exclusive: another command ran in between")
    check_counter(counter_public)
    if not 1 <= value < 2**64:
        raise Bad("counter value out of range")
    seq = spend_sequence(sha256(text), name_of(counter_public), value)
    if a["digest"] != audit_digest(seq):
        raise Bad("audit digest does not match: other text, other counter or other value")
    return {"value": value, "clock": a["clock"], "firmware": a["firmware"]}


# ---------- AK enrollment (credential activation against the EK) ----------
def kdfa(key: bytes, label: bytes, ctx_u: bytes, ctx_v: bytes, bits: int) -> bytes:
    out, i = b"", 1
    while len(out) * 8 < bits:
        out += hmac.new(key, u32(i) + label + b"\x00" + ctx_u + ctx_v + u32(bits), hashlib.sha256).digest()
        i += 1
    return out[:bits // 8]


def make_credential(ek_public: rsa.RSAPublicKey, ak_name: bytes, secret: bytes):
    """TPM2_MakeCredential in software (RSA EK, AES-128 storage, SHA-256): returns (credentialBlob, encryptedSecret)
    as the TPM2B payloads ActivateCredential takes. Only the TPM holding the EK and a loaded object named ak_name can
    get `secret` back."""
    seed = os.urandom(32)
    enc_seed = ek_public.encrypt(seed, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
                                                    label=b"IDENTITY\x00"))
    sym = kdfa(seed, b"STORAGE", ak_name, b"", 128)
    c = Cipher(algorithms.AES(sym), CFB(b"\x00" * 16)).encryptor()
    enc_identity = c.update(b2(secret)) + c.finalize()
    hkey = kdfa(seed, b"INTEGRITY", b"", b"", 256)
    outer = hmac.new(hkey, enc_identity + ak_name, hashlib.sha256).digest()
    return b2(outer) + enc_identity, enc_seed


def spki_hex(key) -> str:
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo).hex()


def _der(b: bytes, i: int):
    """(tag, start of value, end of value) of the DER element at i."""
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, i, i + n


def cert_spki(cert_der: bytes) -> bytes:
    """SubjectPublicKeyInfo of a certificate, read by hand: TPM EK certificates often break strict DER (explicit
    critical=FALSE), which the cryptography library refuses."""
    _, s, _ = _der(cert_der, 0)            # Certificate
    _, s, _ = _der(cert_der, s)            # TBSCertificate
    i = s
    if cert_der[i] == 0xA0:                # [0] version
        i = _der(cert_der, i)[2]
    for _ in range(5):                     # serial, signature, issuer, validity, subject
        i = _der(cert_der, i)[2]
    return cert_der[i:_der(cert_der, i)[2]]


def ek_public_from_cert(cert_der: bytes) -> rsa.RSAPublicKey:
    return serialization.load_der_public_key(cert_spki(cert_der))


# ---------- notes: key and signature strings in BYTE-NOTE1 transfers ----------
KEY_TAG = b"TPM1"


def note_key(value: int, counter_public: bytes, ak_public: bytes) -> str:
    """Owner "key" of a TPM note: which counter value of which TPM counter, signed for by which AK."""
    return (KEY_TAG + struct.pack(">Q", value) + b2(counter_public) + b2(ak_public)).hex()


def parse_note_key(key_hex: str):
    """(value, counter_public, ak_public), or None if this is not a TPM note key."""
    if not key_hex.startswith(KEY_TAG.hex()):
        return None
    r = R(bytes.fromhex(key_hex), len(KEY_TAG))
    value, counter_public, ak_public = r.u64(), r.b2(), r.b2()
    if r.i != len(r.b):
        raise Bad("TPM note key has trailing bytes")
    return value, counter_public, ak_public


def proof_hex(proof: dict) -> str:
    return (b2(base64.b64decode(proof["attest"])) + base64.b64decode(proof["sig"])).hex()


def proof_of(sig_hex: str) -> dict:
    r = R(bytes.fromhex(sig_hex))
    attest = r.b2()
    return {"attest": base64.b64encode(attest).decode(), "sig": base64.b64encode(r.b[r.i:]).decode()}


def verify_note(key_hex: str, text: bytes, sig_hex: str) -> bool:
    try:
        value, counter_public, ak_public = parse_note_key(key_hex)
        verify_spend(proof_of(sig_hex), text, ak_public, counter_public, value)
        return True
    except (Bad, ValueError, TypeError, struct.error):
        return False


# ---------- the AK record that travels with a binding (task 96c3) ----------
#
# A self-contained record of an AK: its public area, the EK certificate of the TPM and the certificate chain above it
# (as far as the maker publishes it). What any node can check from the record alone: the AK is a restricted ECDSA key
# bound to its TPM (attributes of the public area), the EK certificate parses and holds an EK key, each certificate of
# the chain is signed by the next one, and the last one by a maker root of EK_ROOTS (bundled, like the Android roots).
# What NO record can show: that this AK sits in the TPM of that EK. The EK decrypts and signs nothing; the link AK <-> EK
# is credential activation (make_credential above), which convinces only the party that chose the secret. Anyone can copy
# an EK certificate and attach a software key. So the record CARRIES the evidence to every node, but an AK counts only
# when its name is in trusted_aks (the activation made on the PC, bundled) - or, later, when the node ran the activation
# itself over the link against this EK (stage E2b, mesh/places.py; needs an "activate" step in the elevated helper).
EK_ROOTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "roots", "tpm_ek_roots.pem")
SIG_HASH = {"2a8648ce3d040302": hashes.SHA256, "2a8648ce3d040303": hashes.SHA384, "2a8648ce3d040304": hashes.SHA512,
            "2a864886f70d01010b": hashes.SHA256, "2a864886f70d01010c": hashes.SHA384, "2a864886f70d01010d": hashes.SHA512}
AK_CHAIN_MAX, AK_CERT_MAX = 8, 4096


def cert_parts(der: bytes):
    """(TBS bytes, signature algorithm OID hex, signature bytes) read by hand (EK certificates break strict DER)."""
    _, s, e = _der(der, 0)
    if e != len(der):
        raise Bad("certificate has trailing bytes")
    _, ts, te = _der(der, s)
    tbs = der[s:te]
    _, a, ae = _der(der, te)
    tag, os_, oe = _der(der, a)
    if tag != 0x06:
        raise Bad("signature algorithm malformed")
    _, bs, be = _der(der, ae)
    return tbs, der[os_:oe].hex(), der[bs + 1:be]   # bit string: first byte = unused bits (0)


def cert_signed_by(child: bytes, issuer: bytes) -> bool:
    try:
        tbs, alg, sig = cert_parts(child)
        key = serialization.load_der_public_key(cert_spki(issuer))
        h = SIG_HASH[alg]()
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, tbs, ec.ECDSA(h))
        else:
            key.verify(sig, tbs, padding.PKCS1v15(), h)
        return True
    except Exception:   # noqa: BLE001  (any parse or signature fault: not signed by it)
        return False


def load_ek_roots(path: str = EK_ROOTS) -> list:
    try:
        with open(path, "rb") as f:
            pem = f.read()
    except OSError:
        return []
    out = []
    for block in pem.split(b"-----BEGIN CERTIFICATE-----")[1:]:
        body = block.split(b"-----END CERTIFICATE-----")[0]
        try:
            out.append(base64.b64decode(b"".join(body.split())))
        except ValueError:
            continue
    return out


def ak_record(ak_public: bytes, ek_cert: bytes, chain=(), tpm: str = "") -> dict:
    return {"ak_public": ak_public.hex(), "ek_cert": base64.b64encode(ek_cert).decode(),
            "ek_chain": [base64.b64encode(c).decode() for c in chain], "tpm": str(tpm)[:120]}


def check_ak_record(r, trusted=None, roots=None) -> dict:
    """What the record shows by itself, and whether the AK counts (enrolled). Never raises."""
    out = {"ok": False, "name": None, "enrolled": False, "ek_issuer_root": False, "why": ""}
    try:
        akpub = bytes.fromhex(r["ak_public"])
        ak_key(akpub)
        out["name"] = name_of(akpub).hex()
        ek = base64.b64decode(r["ek_cert"], validate=True)
        chain = [base64.b64decode(c, validate=True) for c in r.get("ek_chain") or []]
        if len(ek) > AK_CERT_MAX or len(chain) > AK_CHAIN_MAX or any(len(c) > AK_CERT_MAX for c in chain):
            raise Bad("EK certificate or chain too large")
        cert_parts(ek)
        serialization.load_der_public_key(cert_spki(ek))   # holds a key (the EK)
        certs = [ek] + chain
        for child, parent in zip(certs, certs[1:]):
            if not cert_signed_by(child, parent):
                raise Bad("EK chain broken: a certificate is not signed by the next one")
        roots = load_ek_roots() if roots is None else roots
        out["ek_issuer_root"] = any(cert_signed_by(certs[-1], root) for root in roots)
    except (KeyError, TypeError, ValueError, IndexError, Bad) as e:
        out["why"] = f"AK record malformed: {e}"
        return out
    trusted = trusted_aks() if trusted is None else trusted
    out["ok"] = True
    out["enrolled"] = out["name"] in trusted
    out["why"] = ("AK enrolled by credential activation" if out["enrolled"]
                  else "AK not enrolled: the record cannot prove that it sits in the TPM of this EK")
    return out


def trusted_aks(path=os.path.join(os.path.dirname(os.path.abspath(__file__)), "roots", "tpm_aks.json")) -> dict:
    """AK name (hex) -> enrollment record. An AK gets in only after credential activation against the EK of a
    manufacturer EK certificate (pc/tpm_notes_live.py does it); the record keeps the evidence."""
    import json
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def check_note_key(key_hex: str, trusted=None) -> dict:
    """Grade of a TPM note key: "chip" if its AK is a valid restricted TPM key that was enrolled against an EK."""
    try:
        value, counter_public, ak_public = parse_note_key(key_hex)
        ak_key(ak_public)
        check_counter(counter_public)
        if not 1 <= value < 2**64:
            raise Bad("counter value out of range")
    except (Bad, ValueError, TypeError, struct.error) as e:
        return {"grade": "no_chip", "why": f"TPM key malformed: {e}"}
    name = name_of(ak_public).hex()
    trusted = trusted_aks() if trusted is None else trusted
    if name not in trusted:
        return {"grade": "no_chip", "why": "AK not enrolled against a TPM EK certificate"}
    return {"grade": "chip", "why": f"TPM counter value {value}, single use enforced by the TPM ({trusted[name].get('tpm', 'TPM')})"}
