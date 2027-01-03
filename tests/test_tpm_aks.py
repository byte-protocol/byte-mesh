"""The bundled TPM enrollment list (mesh/roots/tpm_aks.json) holds the PC's Intel PTT AK and the Notebook's Nuvoton AK
(task 4ce2, 26.12.2026: a third chip place next to the PC and the phone with the verified chip). Every record passes the
node's own check (tpmproof.check_ak_record: AK parses, EK certificate holds a key, chain reaches a bundled maker root)
under the name it is filed under, and the Notebook fixture (the live run of tools/tpm_helper/enrol_ak.py) is the record."""
import json
import os
import unittest

from mesh import tpmproof

HERE = os.path.dirname(os.path.abspath(__file__))


class EnrolledAks(unittest.TestCase):
    def test_every_record_checks_under_its_name(self):
        aks = tpmproof.trusted_aks()
        self.assertGreaterEqual(len(aks), 2, "PC (Intel PTT) and Notebook (Nuvoton NTC) must be enrolled")
        for name, rec in aks.items():
            out = tpmproof.check_ak_record(rec, trusted=aks)
            self.assertTrue(out["ok"], (name, out["why"]))
            self.assertEqual(out["name"], name, "the record is filed under another AK name")
            self.assertTrue(out["enrolled"], name)
            self.assertTrue(out["ek_issuer_root"], f"{name}: the EK certificate does not reach a bundled maker root")
            self.assertIn("tpm", rec)
            self.assertIn("enrolled", rec)

    def test_notebook_record_is_the_live_run(self):
        with open(os.path.join(HERE, "fixtures", "notebook-tpm-live-2026-12-26.json"), encoding="utf-8") as f:
            live = json.load(f)
        self.assertTrue(live["ok"] and live["activated"], "credential activation on the Notebook succeeded")
        aks = tpmproof.trusted_aks()
        self.assertIn(live["ak_name"], aks)
        self.assertEqual(aks[live["ak_name"]]["ak_public"], live["record"][live["ak_name"]]["ak_public"])
        self.assertEqual(aks[live["ak_name"]]["ek_cert"], live["record"][live["ak_name"]]["ek_cert"])
        self.assertIn("Nuvoton", aks[live["ak_name"]]["tpm"])

    def test_pc_and_notebook_are_different_tpms(self):
        aks = tpmproof.trusted_aks()
        self.assertEqual(len({r["ek_cert"] for r in aks.values()}), len(aks))


if __name__ == "__main__":
    unittest.main()
