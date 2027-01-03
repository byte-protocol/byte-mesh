# Third-party notices (byte-mesh)

What the Python node ships or depends on, with the licence as stated by the component. BYTE's own licence is MIT (`LICENSE`, 24.12.2026). This list was compiled on 24.12.2026 (task 803e) from the package metadata; entries marked
«to verify» were not read from the component itself.

| Component | Licence | Where |
|---|---|---|
| Python 3.10 (PC) / 3.11 (Android, Chaquopy build) | PSF-2.0 | interpreter |
| cryptography 50.0.2 (PC, `requirements.txt` minimum), 42.0.8 (Android wheel of Chaquopy, with its OpenSSL 3.0.18 in `libcrypto_python.so`), the distro packages on the laptop (46.0.5) and the entry-point server (41.0.7) | Apache-2.0 OR BSD-3-Clause | see the row below; versions checked against OSV in `docs/THIRD-PARTY-CHECK.md` |
| cryptography | Apache-2.0 OR BSD-3-Clause | requirements.txt (50.x on the PC, 42.0.8 wheel in the APK) |
| cffi | MIT | dependency of cryptography |
| pycparser | BSD-3-Clause | dependency of cffi |
| numpy | BSD-3-Clause | sound way (optional) |
| reedsolo | Unlicense / MIT-0 | sound way |
| Pillow (optional; 12.3.0 on the PC, the newest wheel for Python 3.10; the internet exit opens JPEG/PNG/GIF/WebP only) | MIT-CMU (HPND) | QR / images |
| wasmtime (optional) | Apache-2.0 WITH LLVM-exception | programs sandbox |
| Mozilla CA certificate bundle (`mesh/cacert.pem`, from curl.se/ca) | MPL-2.0 | TLS roots of the gateway and the Android node (no system store there) |
| EFF long wordlist (`mesh/words/en.txt`, ten words replaced, see `docs/ADDRESS.md`) | CC BY 3.0 | three-word addresses |
| Android key attestation roots and revocation status (`mesh/roots/android_*`) | published by Google for this purpose | chip places of phones |
| TPM endorsement roots (`mesh/roots/tpm_ek_roots.pem`), secure-element roots (`se_roots.pem`) | manufacturer certificates, public | chip places of PCs / SE (to verify the exact terms per vendor) |
| Chaquopy target libraries in the APK (libpython, OpenSSL, SQLite, libffi) | Chaquopy MIT; OpenSSL Apache-2.0; SQLite public domain; libffi MIT (to verify against the shipped versions) | Android node runtime |

No GPL or AGPL component is shipped. MPL-2.0 files (the CA bundle) are shipped unchanged apart from this notice.

Known issues: `python -I -X utf8 tools/third_party_check.py` lists every component of both repositories with its exact version (this file's rows, the packages installed on the building machine, the Android wheel pins, a built APK runtime, the desktop `Cargo.lock`) and asks OSV (https://osv.dev) for known advisories; the committed result is `docs/THIRD-PARTY-CHECK.md`, judged advisories with a re-read date are in `tools/third_party_accepted.json` (release checklist R19). Run it before every release and whenever a date in that file has passed.
