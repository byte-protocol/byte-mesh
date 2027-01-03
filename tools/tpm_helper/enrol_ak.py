"""Enrol the TPM attestation key (AK) of THIS Windows computer for mesh/roots/tpm_aks.json (docs/TPM-PURSE.md).

    python tools\\tpm_helper\\enrol_ak.py --tpm "Nuvoton NTC, Notebook of the owner" --out ak_record.json

Credential activation (TPM2_MakeCredential / TPM2_ActivateCredential): the script reads the maker's EK certificate out
of the TPM (NV index 0x01C00002, the RSA EK of the TCG default template), creates the AK (a primary key under the
endorsement hierarchy with the same template as tools/tpm_helper/tpm_helper.py and byte-fieldtest pc/tpm2.py, so it is
the same key every time), wraps a fresh secret for the EK bound to the AK's name, and lets the TPM unwrap it. Only a TPM
that holds the private EK of that certificate AND that AK can answer with the secret. The record it writes is the entry
for mesh/roots/tpm_aks.json: AK public area, EK certificate, the issuer chain above it (as far as the TPM carries it in
NV 0x01C00100) and the evidence. The same run checks the record like every node does (mesh/tpmproof.check_ak_record):
the EK certificate must reach one of the bundled maker roots (mesh/roots/tpm_ek_roots.pem).

Needs the TPM through TBS (Windows): run from the repository root (imports mesh.tpmproof) as an administrator; the
TPM-Helper task is not needed for this. Nothing is written into the TPM (no counter, no persistent key).
"""
import argparse
import base64
import hashlib
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import tpm_helper as th  # noqa: E402
from mesh import tpmproof as tp  # noqa: E402

u16, u32, b2 = th.u16, th.u32, th.b2
th.CC.update(ActivateCredential=0x147, PolicySecret=0x151)   # the two commands the helper itself never needs
# TCG default EK template L-1 (RSA 2048, AES-128-CFB): the key in the manufacturer's EK certificate (pc/tpm2.py)
EK_POLICY = bytes.fromhex("837197674484B3F81A90CC8D46A5D724FD52D76E06520B64F2A1DA1B331469AA")
EK_TEMPLATE = (u16(0x0001) + u16(th.ALG_SHA256) + u32(0x000300B2) + b2(EK_POLICY)
               + u16(0x0006) + u16(128) + u16(0x0043) + u16(th.ALG_NULL) + u16(2048) + u32(0) + b2(b"\x00" * 256))
EK_CERT_INDEX = 0x01C00002        # RSA EK certificate (TCG EK Credential Profile)
EK_CHAIN_INDEX = 0x01C00100       # optional: the issuer chain of the EK certificate (TCG), Intel PTT fills it


class PolicySess:
    def __init__(self, handle):
        self.h = handle

    def area(self, cp):
        return u32(self.h) + b2(b"") + bytes([th.ATTR_CONTINUE]) + b2(b"")

    def response(self, nonce, attrs, mac, rp):
        pass


class Tpm(th.Tpm):
    def ek(self):
        params = b2(u16(0) + u16(0)) + b2(EK_TEMPLATE) + b2(b"") + u32(0)
        (h,), out = self.call("CreatePrimary", [th.RH_ENDORSEMENT], [u32(th.RH_ENDORSEMENT)], params, [th.Pw()], n_out_handles=1)
        return h, th.R(out).b2()

    def nv_read_all(self, index):
        pub, name = self.nv_public(index)
        size = tp.parse_nv_public(pub)["size"]
        data = b""
        while len(data) < size:
            n = min(512, size - len(data))
            _, out = self.call("NV_Read", [index, index], [name, name], u16(n) + u16(len(data)), [th.Pw()])
            data += th.R(out).b2()
        return data

    def ek_cert(self):
        return der_cut(self.nv_read_all(EK_CERT_INDEX))

    def ek_chain(self):
        """The certificates in the TCG chain index, if the TPM has one (Intel PTT does, many Nuvoton TPMs do not)."""
        try:
            data = self.nv_read_all(EK_CHAIN_INDEX)
        except th.TpmError:
            return []
        out = []
        while len(data) > 4 and data[0] == 0x30:
            c = der_cut(data)
            out.append(c)
            data = data[len(c):]
        return out

    def activate(self, ak_handle, ak_name, ek_handle, ek_name, blob, secret):
        params = b2(os.urandom(16)) + b2(b"") + bytes([0x01]) + u16(th.ALG_NULL) + u16(th.ALG_SHA256)   # policy session
        (ps,), _ = self.call("StartAuthSession", [th.RH_NULL, th.RH_NULL], params=params, n_out_handles=1)
        try:
            self.call("PolicySecret", [th.RH_ENDORSEMENT, ps], [u32(th.RH_ENDORSEMENT), u32(ps)],
                      b2(b"") + b2(b"") + b2(b"") + u32(0), [th.Pw()])
            _, out = self.call("ActivateCredential", [ak_handle, ek_handle], [ak_name, ek_name],
                               b2(blob) + b2(secret), [th.Pw(), PolicySess(ps)])
            return th.R(out).b2()
        finally:
            self.flush(ps)


def der_cut(data: bytes) -> bytes:
    """The first DER SEQUENCE of a buffer (NV indexes are padded after the certificate)."""
    if len(data) < 4 or data[0] != 0x30:
        raise ValueError("no DER certificate at the start of the NV index")
    if data[1] == 0x82:
        ln = int.from_bytes(data[2:4], "big") + 4
    elif data[1] == 0x81:
        ln = data[2] + 3
    else:
        ln = data[1] + 2
    return data[:ln]


def issuer_cn(der: bytes) -> str:
    try:
        from cryptography import x509
        c = x509.load_der_x509_certificate(der)
        return c.issuer.rfc4514_string()
    except Exception:   # EK certificates break strict DER now and then: the record still works without the text
        try:
            return tp.cert_parts(der).get("issuer", "")  # pragma: no cover
        except Exception:
            return ""


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tpm", required=True, help="words for the record: maker, model, whose computer")
    ap.add_argument("--out", default="ak_record.json")
    ap.add_argument("--evidence", default="", help="where the live run is kept (file name for the record)")
    a = ap.parse_args()
    t = Tpm()
    akh, akpub = t.ak()
    ekh, ekpub = t.ek()
    try:
        cert = t.ek_cert()
        chain = t.ek_chain()
        ek = tp.ek_public_from_cert(cert)
        secret = os.urandom(32)
        blob, enc = tp.make_credential(ek, tp.name_of(akpub), secret)
        got = t.activate(akh, tp.name_of(akpub), ekh, tp.name_of(ekpub), blob, enc)
    finally:
        t.flush(ekh)
        t.flush(akh)
    ok = got == secret
    name = tp.name_of(akpub).hex()
    rec = tp.ak_record(akpub, cert, chain, a.tpm)
    rec["ek_cert_issuer"] = issuer_cn(cert)
    rec["enrolled"] = time.strftime("%Y-%m-%d %H:%M") + ", TPM2_ActivateCredential against the EK of that certificate (tools/tpm_helper/enrol_ak.py)"
    rec["evidence"] = a.evidence or os.path.basename(a.out)
    rec["ek_chain_source"] = (f"TPM NV index 0x{EK_CHAIN_INDEX:08X} ({len(chain)} certificates)" if chain
                              else "the TPM carries no chain index; the issuer is one of the bundled maker CAs (mesh/roots/tpm_ek_roots.pem)")
    check = tp.check_ak_record(rec, trusted={name: rec})
    out = {"ok": ok and check["ok"] and check["ek_issuer_root"], "activated": ok, "ak_name": name, "check": check,
           "ek_cert_sha256": hashlib.sha256(cert).hexdigest(), "record": {name: rec}}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps({k: v for k, v in out.items() if k != "record"}, indent=1))
    if not ok:
        print("FAIL: the TPM did not return the secret: the AK does not sit in the TPM of this EK certificate", file=sys.stderr)
        sys.exit(1)
    if not check["ek_issuer_root"]:
        print("FAIL: the EK certificate does not reach a bundled maker root (mesh/roots/tpm_ek_roots.pem); add the maker's CA first", file=sys.stderr)
        sys.exit(1)
    print("written", a.out, "- merge record into mesh/roots/tpm_aks.json")


if __name__ == "__main__":
    main()
