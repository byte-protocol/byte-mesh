"""An ESP32 with an ATECC608 as the chip of a place (task 110b, 26.12.2026; UNTESTED ON HARDWARE, firmware not written yet).

The BYTE node is Python and does not run on an ESP32 (docs/SE-PLACE.md §4). What an ESP32 CAN be is the secure element's
carrier: the ATECC608 sits on its I2C bus (ESP32-WROOM-32SE: SDA 21, SCL 22) and the ESP32 talks to the machine that runs
the node over USB serial, one JSON line per command and reply (the same style as byte/esp32, README «Interface»):

    {"cmd":"se_info"}                      -> {"ok":true,"type":"trustgo"|"custom"|"none","sn":"<hex>","addr":53}
    {"cmd":"se_chain"}                     -> {"ok":true,"chain":["<b64 DER device cert>","<b64 DER signer cert>"]}
    {"cmd":"se_sign","digest":"<hex 32>"}  -> {"ok":true,"sig":"<hex 64 = r||s>"}      (slot 0, atcab_sign)

`type` is what the firmware reads from the chip's lock bits and certificate slots: «trustgo» = factory chain of Microchip,
«custom» = blank or owner-provisioned (esp_cryptoauth_utility): then `se_chain` returns the owner's own, self-signed chain
and the node refuses it (mesh/attest_se.py `classify_chain` says why). The helper below plugs into tools/se_place.py as
`--esp32 COM5` instead of an I2C chip on a Raspberry Pi; everything else (enroll, serve) is the same.
"""
import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import attest_se  # noqa: E402


class Esp32Chip:
    """Same two methods as se_place.Chip: chain() -> [DER device, DER signer], sign(text) -> DER signature."""

    def __init__(self, port=None, baud=115200, ser=None):
        if ser is None:
            import serial   # pyserial, imported here so the file loads without it
            ser = serial.Serial(port, baud, timeout=5)
        self.ser = ser
        info = self.call({"cmd": "se_info"})
        self.type = info.get("type")
        if self.type == "none":
            raise SystemExit("ESP32 answers, but no ATECC608 on its I2C bus")

    def call(self, cmd: dict) -> dict:
        self.ser.write((json.dumps(cmd) + "\n").encode())
        line = self.ser.readline()
        if not line:
            raise RuntimeError("ESP32 gave no answer to %s" % cmd.get("cmd"))
        out = json.loads(line.decode())
        if not out.get("ok"):
            raise RuntimeError("ESP32 refused %s: %s" % (cmd.get("cmd"), out.get("error", "?")))
        return out

    def chain(self) -> list:
        chain = self.call({"cmd": "se_chain"})["chain"]
        kind = attest_se.classify_chain(chain)
        if kind["kind"] != "maker":
            print("WARNING: this chip's chain is «%s» (%s): the node will not give it a place" % (kind["kind"], kind["why"]),
                  file=sys.stderr)
        return [base64.b64decode(c) for c in chain]

    def sign(self, text: bytes) -> bytes:
        raw = bytes.fromhex(self.call({"cmd": "se_sign", "digest": hashlib.sha256(text).hexdigest()})["sig"])
        return attest_se.raw_to_der(raw)
