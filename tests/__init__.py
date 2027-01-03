"""byte-mesh tests. Nodes started by a test keep their configured names («Laptop», «PC») so route and event assertions stay
readable; on a real device every name to the outside is the anonymous BYTE-<word><2 hex> (mesh/anonname.py, owner 14.12.2026).
A test that checks the anonymous names sets "lab_names": false in its node config (tests/test_contact_fee.py)."""
import os

os.environ.setdefault("BYTE_LAB_NAMES", "1")
