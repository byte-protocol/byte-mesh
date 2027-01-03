"""Host helper for a secure element place (mesh/attest_se.py, task c5a4): a Raspberry Pi (or any Linux box) with an
ATECC608B-TNGTLS on I2C runs the BYTE node and this helper. UNTESTED ON HARDWARE (22.12.2026: no chip on the desk).

    pip install cryptoauthlib          # Microchip's python binding (needs libcryptoauth.so; on Debian/Raspberry Pi OS
                                       # build it from github.com/MicrochipTech/cryptoauthlib with -DATCA_HAL_I2C=ON)
    python tools/se_place.py enroll    # read device + signer certificate from the chip, sign the account's challenge,
                                       # POST /api/place {kind: "se", chain, chip_sig}
    python tools/se_place.py serve     # loop: GET /api/place/sign -> the chip signs each beacon text -> POST the sigs

Node API: 127.0.0.1:8480 with the token of data_dir/config.json (BYTE_TOKEN or --token). The ATECC608 signs a 32-byte
digest with slot 0 (the Trust&GO device key) and returns r||s; attest_se.raw_to_der wraps it for attest.verify_chip.
I2C address of a Trust&GO part is 0x35 (7-bit; cryptoauthlib wants it shifted: 0x6A), a TrustCustom part sits at 0x60.
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import attest_se  # noqa: E402


def api(base, token, path, body=None):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-Byte-Token": token, "Content-Type": "application/json"},
                                 method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=20) as f:
        return json.loads(f.read().decode())


class Chip:
    """The ATECC608 through cryptoauthlib's python binding. Only what the place needs: the two certificates and signing."""

    def __init__(self, bus=1, address=0x6A):
        import cryptoauthlib as cal   # noqa: F401 - imported here so the rest of the file loads without the library
        self.cal = cal
        cfg = cal.cfg_ateccx08a_i2c_default()
        cfg.cfg.atcai2c.address = address
        cfg.cfg.atcai2c.bus = bus
        cfg.devtype = cal.get_device_type_id("ATECC608")
        if cal.atcab_init(cfg) != cal.Status.ATCA_SUCCESS:
            raise SystemExit("ATECC608 not found on I2C (bus %d, address 0x%02x)" % (bus, address))

    def chain(self) -> list:
        """[device cert, signer cert] as DER, rebuilt from the compressed slots by the Trust&GO certificate definitions."""
        cal = self.cal
        signer_size = cal.AtcaReference(0)
        assert cal.tng_atcacert_max_signer_cert_size(signer_size) == cal.Status.ATCA_SUCCESS
        signer = bytearray(signer_size.value)
        assert cal.tng_atcacert_read_signer_cert(signer, signer_size) == cal.Status.ATCA_SUCCESS
        signer = bytes(signer[:signer_size.value])
        device_size = cal.AtcaReference(0)
        assert cal.tng_atcacert_max_device_cert_size(device_size) == cal.Status.ATCA_SUCCESS
        device = bytearray(device_size.value)
        assert cal.tng_atcacert_read_device_cert(device, device_size, signer) == cal.Status.ATCA_SUCCESS
        return [bytes(device[:device_size.value]), signer]

    def sign(self, text: bytes) -> bytes:
        """DER ECDSA signature of slot 0 over sha256(text)."""
        sig = bytearray(64)
        if self.cal.atcab_sign(0, hashlib.sha256(text).digest(), sig) != self.cal.Status.ATCA_SUCCESS:
            raise RuntimeError("atcab_sign failed")
        return attest_se.raw_to_der(bytes(sig))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("enroll", "serve", "chain"))
    ap.add_argument("--api", default="http://127.0.0.1:8480")
    ap.add_argument("--token", default=os.environ.get("BYTE_TOKEN", ""))
    ap.add_argument("--bus", type=int, default=1)
    ap.add_argument("--address", type=lambda x: int(x, 0), default=0x6A)
    ap.add_argument("--esp32", default="", metavar="PORT", help="the chip sits on an ESP32 at this serial port (tools/esp32_se.py), not on this machine's I2C")
    ap.add_argument("--every", type=float, default=5.0, help="seconds between looks at /api/place/sign (serve)")
    a = ap.parse_args()
    if a.esp32:
        from tools.esp32_se import Esp32Chip
        chip = Esp32Chip(a.esp32)
    else:
        chip = Chip(a.bus, a.address)
    if a.cmd == "chain":
        for der in chip.chain():
            print(base64.b64encode(der).decode())
        return
    if a.cmd == "enroll":
        st = api(a.api, a.token, "/api/place/sign")
        challenge = bytes.fromhex(st["challenge"])
        chain = [base64.b64encode(c).decode() for c in chip.chain()]
        chip_sig = base64.b64encode(chip.sign(challenge)).decode()
        out = api(a.api, a.token, "/api/place", {"kind": "se", "chain": chain, "chip_sig": chip_sig})
        print(json.dumps(out, indent=1))
        return
    while True:   # serve: the chip signs the beacon of every round (mesh/rounds.py chip_texts / chip_signed)
        try:
            st = api(a.api, a.token, "/api/place/sign")
            sigs = [{"id": t["id"], "sig": base64.b64encode(chip.sign(bytes.fromhex(t["text"]))).decode()} for t in st.get("texts") or []]
            if sigs:
                print(time.strftime("%H:%M:%S"), api(a.api, a.token, "/api/place/sign", {"sigs": sigs}))
        except Exception as e:   # noqa: BLE001 - keep serving
            print(time.strftime("%H:%M:%S"), "error:", e, file=sys.stderr)
        time.sleep(a.every)


if __name__ == "__main__":
    main()
