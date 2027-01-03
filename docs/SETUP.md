# Setup

byte-mesh runs on Python 3.10 or newer. The third-party packages are listed in `requirements.txt`
in the repo root:

```
python -m pip install -r requirements.txt
```

| Package | Needed for | Required? |
|---|---|---|
| `cryptography` | keys, signatures, sealing (`mesh/crypto.py`, `mesh/link.py`, `mesh/shares.py`) | yes |
| `numpy` | data over a phone call (`mesh/phone/*`) | for the phone-call path and its tests |
| `reedsolo` | error correction of the phone-call frames (`mesh/phone/frames.py`) | for the phone-call path and its tests |
| `Pillow` | shrinking images at the internet exit (`mesh/internet_exit.py`) | no, the exit works without it |

Minimum versions are the versions the tests ran with (11.12.2026). Everything else is the standard library.

`devices.py` (device run on phone C/the laptop/PC) additionally uses the the assistant helper `byte_helper` and `paramiko` from the
the assistant project environment; it is not needed for the tests.

Check: `python -I -X utf8 tools/run_suite.py` (every module in its own process, exit 0 = green; about 21 minutes on the PC) or `python -I -X utf8 -m unittest discover -s tests -t .`.
