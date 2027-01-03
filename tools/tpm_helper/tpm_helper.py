"""BYTE TPM helper (Windows): the only part of the PC purse that runs elevated (docs/TPM-PURSE.md).

Windows (TBS) blocks TPM2_GetSessionAuditDigest for standard users (0x80280400), and the spend proof needs it. So the
app (standard user) writes a request file and starts the scheduled task "\\BYTE\\TPM-Helper" (set up once with one UAC
by install_tpm_helper.ps1). The task runs this script elevated from a folder only administrators can write
(C:\\Program Files\\BYTE TPM Helper, with its own copy of the Python runtime, started with -I -S), answers every
waiting request and exits. Nothing stays running.

Requests  C:\\ProgramData\\BYTE-TPM\\req\\<id>.json   (users may create files here)
Answers   C:\\ProgramData\\BYTE-TPM\\resp\\<id>.json  (only administrators write, users read)

    {"op": "info"[, "index"]}                               -> {"ok", "ak_public", "counter_public", "value"}
    {"op": "spend", "text_hash": hex64, "value"[, "index"]} -> {"ok", "proof": {...}} or {"ok": false, "used": true}

index: one of COUNTERS (the PC purse's counter, and a second one for test purses); nothing else in the TPM is touched.
"tpm_helper.py --define" (only from install_tpm_helper.ps1, elevated) creates missing counters.

The helper signs nothing on its own: it runs exactly Hash(text_hash) -> NV_Read -> NV_Increment in one exclusive audit
session and has the TPM sign the digest with the AK (the same sequence as byte-fieldtest pc/tpm2.py). Only the standard
library, no third-party package is loaded elevated.
"""
import base64
import ctypes
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time

BASE = os.environ.get("BYTE_TPM_SPOOL") if "--test-spool" in sys.argv else os.path.join(
    os.environ.get("ProgramData", r"C:\ProgramData"), "BYTE-TPM")
REQ, RESP = os.path.join(BASE, "req"), os.path.join(BASE, "resp")
LOG = os.path.join(BASE, "helper.log")
ID = re.compile(r"[0-9a-f]{16,32}")
GRACE_S = 2.0          # keep looking for new requests this long before exiting

RH_OWNER, RH_NULL, RH_ENDORSEMENT, RS_PW = 0x40000001, 0x40000007, 0x4000000B, 0x40000009
CC = {"NV_DefineSpace": 0x12A, "CreatePrimary": 0x131, "GetSessionAuditDigest": 0x14D, "NV_Increment": 0x134, "NV_Read": 0x14E,
      "FlushContext": 0x165, "NV_ReadPublic": 0x169, "StartAuthSession": 0x176, "Hash": 0x17D}
COUNTER_INDEX = 0x0150B17E
COUNTERS = (COUNTER_INDEX, 0x0150B17F)     # PC purse, test purse
ALG_SHA256, ALG_ECC, ALG_ECDSA, ALG_NULL = 0x000B, 0x0023, 0x0018, 0x0010
ATTR_CONTINUE, ATTR_EXCLUSIVE, ATTR_RESET, ATTR_AUDIT = 0x01, 0x02, 0x04, 0x80
NV_WRITTEN = 1 << 29


def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def b2(b: bytes): return u16(len(b)) + b
def sha256(b: bytes) -> bytes: return hashlib.sha256(b).digest()


# AK: ECC P-256, ECDSA/SHA-256, fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|restricted|sign (same template
# as byte-fieldtest pc/tpm2.py, so the same AK that was enrolled by credential activation)
AK_TEMPLATE = (u16(ALG_ECC) + u16(ALG_SHA256) + u32(0x00050072) + b2(b"")
               + u16(ALG_NULL) + u16(ALG_ECDSA) + u16(ALG_SHA256) + u16(0x0003) + u16(ALG_NULL)
               + b2(b"BYTE-NOTE1 AK") + b2(b""))


class R:
    def __init__(self, b: bytes, i=0):
        self.b, self.i = b, i

    def take(self, n):
        if self.i + n > len(self.b):
            raise ValueError("short TPM answer")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack(">H", self.take(2))[0]
    def u32(self): return struct.unpack(">I", self.take(4))[0]
    def b2(self): return self.take(self.u16())


class TpmError(Exception):
    def __init__(self, where, rc):
        super().__init__(f"{where}: 0x{rc:08X}")
        self.rc = rc


class Used(Exception):
    pass


class Tbs:
    def __init__(self):
        self.dll = ctypes.WinDLL("tbs.dll")

        class P2(ctypes.Structure):
            _fields_ = [("version", ctypes.c_uint32), ("flags", ctypes.c_uint32)]
        self.ctx = ctypes.c_void_p()
        rc = self.dll.Tbsi_Context_Create(ctypes.byref(P2(2, 0b100)), ctypes.byref(self.ctx))
        if rc:
            raise TpmError("Tbsi_Context_Create", rc & 0xFFFFFFFF)

    def raw(self, cmd: bytes) -> bytes:
        buf = ctypes.create_string_buffer(8192)
        n = ctypes.c_uint32(8192)
        rc = self.dll.Tbsip_Submit_Command(self.ctx, 0, 200, cmd, len(cmd), buf, ctypes.byref(n))
        if rc:
            raise TpmError("TBS", rc & 0xFFFFFFFF)
        return buf.raw[:n.value]

    def close(self):
        self.dll.Tbsip_Context_Close(self.ctx)


class Pw:
    def area(self, cp):
        return u32(RS_PW) + b2(b"") + bytes([0]) + b2(b"")

    def response(self, nonce, attrs, mac, rp):
        pass


class AuditSess:
    """Unbound, unsalted HMAC session used only for audit (empty HMAC key)."""
    def __init__(self, handle, nonce_tpm):
        self.h, self.nonce_tpm, self.attrs = handle, nonce_tpm, ATTR_CONTINUE | ATTR_AUDIT | ATTR_RESET
        self.exclusive = []

    def area(self, cp):
        self.nonce_caller = os.urandom(16)
        mac = hmac.new(b"", cp + self.nonce_caller + self.nonce_tpm + bytes([self.attrs]), hashlib.sha256).digest()
        return u32(self.h) + b2(self.nonce_caller) + bytes([self.attrs]) + b2(mac)

    def response(self, nonce, attrs, mac, rp):
        self.nonce_tpm = nonce
        self.exclusive.append(bool(attrs & ATTR_EXCLUSIVE))
        self.attrs = ATTR_CONTINUE | ATTR_AUDIT | ATTR_EXCLUSIVE   # from now on: fail if exclusivity was lost


class Tpm:
    def __init__(self):
        self.tbs = Tbs()

    def call(self, name, handles=(), names=(), params=b"", sessions=(), n_out_handles=0):
        cc = CC[name]
        hb = b"".join(u32(h) for h in handles)
        if sessions:
            cp = sha256(u32(cc) + b"".join(names) + params)
            area = b"".join(s.area(cp) for s in sessions)
            body = hb + u32(len(area)) + area + params
            cmd = u16(0x8002) + u32(10 + len(body)) + u32(cc) + body
        else:
            cmd = u16(0x8001) + u32(10 + len(hb) + len(params)) + u32(cc) + hb + params
        resp = self.tbs.raw(cmd)
        r = R(resp)
        tag, _size, rc = r.u16(), r.u32(), r.u32()
        if rc:
            raise TpmError(name, rc)
        out_handles = [r.u32() for _ in range(n_out_handles)]
        if tag == 0x8002:
            out = r.take(r.u32())
            rp = sha256(u32(0) + u32(cc) + out)
            for s in sessions:
                nonce, attrs, mac = r.b2(), r.u8(), r.b2()
                s.response(nonce, attrs, mac, rp)
        else:
            out = resp[r.i:]
        return out_handles, out

    def flush(self, h):
        try:
            self.call("FlushContext", params=u32(h))
        except TpmError:
            pass

    def ak(self):
        params = b2(u16(0) + u16(0)) + b2(AK_TEMPLATE) + b2(b"") + u32(0)
        (h,), out = self.call("CreatePrimary", [RH_ENDORSEMENT], [u32(RH_ENDORSEMENT)], params, [Pw()], n_out_handles=1)
        return h, R(out).b2()

    def nv_public(self, index=COUNTER_INDEX):
        _, out = self.call("NV_ReadPublic", [index])
        r = R(out)
        return r.b2(), r.b2()

    def define_counter(self, index):
        """Needs admin. Counter with empty auth: anyone may increment, that only burns values, it never repeats one."""
        attrs = (1 << 4) | (1 << 2) | (1 << 18) | (1 << 25)   # NT_COUNTER, AUTHWRITE, AUTHREAD, NO_DA
        pub = u32(index) + u16(ALG_SHA256) + u32(attrs) + b2(b"") + u16(8)
        self.call("NV_DefineSpace", [RH_OWNER], [u32(RH_OWNER)], b2(b"") + b2(pub), [Pw()])
        _, name = self.nv_public(index)
        self.call("NV_Increment", [index, index], [name, name], b"", [Pw()])   # first write sets TPMA_NV_WRITTEN

    def read_counter(self, index=COUNTER_INDEX):
        _, name = self.nv_public(index)
        _, out = self.call("NV_Read", [index, index], [name, name], u16(8) + u16(0), [Pw()])
        return struct.unpack(">Q", R(out).b2())[0]

    def spend(self, text_hash: bytes, value: int, ak_handle, index=COUNTER_INDEX, tries=20):
        """Hash -> NV_Read -> NV_Increment in one exclusive audit session, digest signed by the AK.
        Used if the counter already passed value-1; retries when another program used the TPM before the increment."""
        for _ in range(tries):
            pub, name = self.nv_public(index)
            if not struct.unpack(">I", pub[6:10])[0] & NV_WRITTEN:
                raise Used("counter was never written")
            now = self.read_counter(index)
            if now >= value:
                raise Used(f"counter is at {now}, value {value} is already used")
            if now < value - 1:
                raise Used(f"counter is at {now}, value {value} is not reachable in one step")
            params = b2(os.urandom(16)) + b2(b"") + bytes([0x00]) + u16(ALG_NULL) + u16(ALG_SHA256)
            (sh,), out = self.call("StartAuthSession", [RH_NULL, RH_NULL], params=params, n_out_handles=1)
            sess = AuditSess(sh, R(out).b2())
            try:
                self.call("Hash", params=b2(text_hash) + u16(ALG_SHA256) + u32(RH_NULL), sessions=[sess])
                _, out = self.call("NV_Read", [index, index], [name, name], u16(8) + u16(0), [Pw(), sess])
                if struct.unpack(">Q", R(out).b2())[0] + 1 != value:
                    self.flush(sh)
                    continue
                self.call("NV_Increment", [index, index], [name, name], b"", [Pw(), sess])
                _, out = self.call("GetSessionAuditDigest", [RH_ENDORSEMENT, ak_handle, sh], [],
                                   b2(os.urandom(16)) + u16(ALG_NULL), [Pw(), Pw()])
            except TpmError as e:
                self.flush(sh)
                if e.rc == 0x121:   # TPM_RC_EXCLUSIVE: another program used the TPM, the increment did not run
                    continue
                raise
            self.flush(sh)
            r = R(out)
            attest, sig = r.b2(), r.take(len(out) - r.i)
            return {"attest": base64.b64encode(attest).decode(), "sig": base64.b64encode(sig).decode(),
                    "exclusive": sess.exclusive}
        raise TpmError("spend: exclusivity lost every time", 0x98F)


def log(text):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + text + "\n")
    except OSError:
        pass


def answer(t: Tpm, req: dict) -> dict:
    op, index = req.get("op"), req.get("index", COUNTER_INDEX)
    if index not in COUNTERS or type(index) is not int:
        return {"ok": False, "error": "unknown counter"}
    if op == "info":
        h, akpub = t.ak()
        t.flush(h)
        cpub, _ = t.nv_public(index)
        return {"ok": True, "ak_public": akpub.hex(), "counter_public": cpub.hex(), "value": t.read_counter(index)}
    if op == "spend":
        th, value = req.get("text_hash"), req.get("value")
        if not (isinstance(th, str) and re.fullmatch(r"[0-9a-f]{64}", th)) or type(value) is not int or not 1 <= value < 2**63:
            return {"ok": False, "error": "malformed spend request"}
        h, _ = t.ak()
        try:
            return {"ok": True, "value": value, "proof": t.spend(bytes.fromhex(th), value, h, index)}
        except Used as e:
            return {"ok": False, "used": True, "error": str(e)}
        finally:
            t.flush(h)
    return {"ok": False, "error": "unknown operation"}


def write_answer(rid, a):
    tmp = os.path.join(RESP, rid + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(a, f)
    os.replace(tmp, os.path.join(RESP, rid + ".json"))


def run_once() -> int:
    """Answers every waiting request, waits GRACE_S for late ones, exits. Returns the number answered."""
    t, done, idle_since = None, 0, time.time()
    try:
        while time.time() - idle_since < GRACE_S:
            names = sorted(n for n in os.listdir(REQ) if n.endswith(".json") and ID.fullmatch(n[:-5]))
            if not names:
                time.sleep(0.1)
                continue
            for n in names:
                rid, p = n[:-5], os.path.join(REQ, n)
                try:
                    with open(p, encoding="utf-8") as f:
                        req = json.loads(f.read(4096))
                    os.remove(p)
                except (OSError, ValueError):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
                    continue
                try:
                    t = t or Tpm()
                    a = answer(t, req if isinstance(req, dict) else {})
                except Exception as e:      # noqa: BLE001 - every failure becomes an answer, never a hanging caller
                    a = {"ok": False, "error": f"{type(e).__name__}: {e}"}
                write_answer(rid, a)
                log(f"{rid} {req.get('op') if isinstance(req, dict) else '?'} value={req.get('value') if isinstance(req, dict) else ''}"
                    f" -> {'ok' if a.get('ok') else a.get('error')}")
                done += 1
            idle_since = time.time()
    finally:
        if t:
            t.tbs.close()
    return done


def tidy(max_age_s=600):
    """Answers nobody picked up (the caller timed out) do not pile up: the user may read them, not delete them."""
    for n in os.listdir(RESP):
        p = os.path.join(RESP, n)
        try:
            if time.time() - os.path.getmtime(p) > max_age_s:
                os.remove(p)
        except OSError:
            pass


def define():
    t = Tpm()
    for index in COUNTERS:
        try:
            t.nv_public(index)
            print(f"counter 0x{index:08X} exists, at {t.read_counter(index)}")
        except TpmError:
            t.define_counter(index)
            print(f"counter 0x{index:08X} defined, at {t.read_counter(index)}")


if __name__ == "__main__":
    if "--define" in sys.argv:
        define()
        sys.exit(0)
    os.makedirs(REQ, exist_ok=True)
    os.makedirs(RESP, exist_ok=True)
    run_once()
    tidy()
