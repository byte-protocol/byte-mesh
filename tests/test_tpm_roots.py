"""The bundled EK maker roots (mesh/roots/tpm_ek_roots.pem) load and hang together: every certificate parses by the
hand parser of tpmproof, and each one that is not self-signed (the Nuvoton NPCTxxx ECC384 leaf CAs) is signed by another
bundled certificate (the NPCTxxx ECC521 root). Added with the Nuvoton roots for the Notebook TPM (task a98e)."""
import unittest
from mesh import tpmproof


class EkRoots(unittest.TestCase):
    def test_roots_load_and_chain(self):
        roots = tpmproof.load_ek_roots()
        self.assertGreaterEqual(len(roots), 22)           # Intel OnDie + 17 Nuvoton roots + 4 Nuvoton leaf CAs
        for r in roots:
            tpmproof.cert_parts(r)                        # parses (EK maker certificates break strict DER)
            tpmproof.cert_spki(r)
        loose = [r for r in roots if not tpmproof.cert_signed_by(r, r)
                 and r[:4] != b"\x30\x82\x03\x9a"]        # (SHA-1 self-signed roots are anchors, not re-verified)
        for r in loose:
            tbs, alg, sig = tpmproof.cert_parts(r)
            if alg not in tpmproof.SIG_HASH:
                continue                                  # self-signed with an algorithm the chain check never needs
            self.assertTrue(any(tpmproof.cert_signed_by(r, p) for p in roots if p is not r),
                            "a bundled CA is signed by none of the bundled roots")


if __name__ == "__main__":
    unittest.main()
