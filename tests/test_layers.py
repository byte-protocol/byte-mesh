"""The four core layers (mesh/layers.py; owner 14.12.2026 20:33 «Zusammenziehen, ja»; byte docs/LAYERS.md).

- Every module and package in mesh/ belongs to exactly one layer (keys, link, relay, ledger) or sits above the core
  (service, assembly). A new file without a place fails here.
- No core module imports a service, except the known debts listed in mesh/layers.py. A new such import fails here;
  a fixed one fails too, until it is removed from the list (so the list stays honest).
- No core layer imports a core layer above it (keys < link < relay < ledger).

python -I -X utf8 -m unittest discover -s tests -p test_layers.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import layers  # noqa: E402


class FourLayers(unittest.TestCase):
    def test_every_module_has_a_layer(self):
        missing = [m for m in layers.modules_on_disk() if m not in layers.MODULES]
        self.assertEqual(missing, [], f"modules without a layer in mesh/layers.py: {missing}")
        gone = [m for m in layers.MODULES if m != "mesh" and m not in layers.modules_on_disk()]
        self.assertEqual(gone, [], f"mesh/layers.py names modules that no longer exist: {gone}")

    def test_layers_are_the_four_core_layers_plus_services(self):
        self.assertEqual(layers.CORE, ("keys", "link", "relay", "ledger"))
        self.assertEqual(set(layers.MODULES.values()), set(layers.CORE) | set(layers.ABOVE))
        # the currency and the price rule are in the core, ByteSearch and hosting are services
        self.assertEqual(layers.layer_of("balance"), "ledger")
        self.assertEqual(layers.layer_of("pricing"), "relay")
        self.assertEqual(layers.layer_of("crypto"), "keys")
        self.assertEqual(layers.layer_of("link"), "link")
        for service in ("search", "crawler", "shares", "programs", "livestream", "contacts", "names", "internet_exit"):
            self.assertEqual(layers.layer_of(service), "service", service)

    def test_core_never_imports_a_service_except_known_debts(self):
        found = layers.violations()
        new = found - layers.KNOWN_DEBTS
        self.assertEqual(new, set(), f"new core -> service imports (move the code or add a reasoned debt): {sorted(new)}")
        fixed = layers.KNOWN_DEBTS - found
        self.assertEqual(fixed, set(), f"debts no longer present, remove them from mesh/layers.py: {sorted(fixed)}")

    def test_no_core_layer_imports_a_layer_above_it(self):
        self.assertEqual(layers.upward(), set())

    def test_core_and_service_module_lists_cover_everything_once(self):
        # byte-core = the four layers + assembly + the update modules the plan moves in (CORE_EXTRA); the rest is a service
        core, services = set(layers.core_modules()), set(layers.service_modules())
        self.assertEqual(core & services, set())
        self.assertEqual(core | services, set(layers.MODULES))
        for m in ("crypto", "link", "pricing", "balance", "node", "apps", "update", "versions", "transfer", "buildinfo"):
            self.assertIn(m, core, m)
        for m in ("search", "shares", "programs", "names", "contacts", "call", "explorer", "webgate", "welcome"):
            self.assertIn(m, services, m)
        self.assertTrue(layers.is_core_file("balance.py"))
        self.assertTrue(layers.is_core_file("phone/__init__.py"))
        self.assertTrue(layers.is_core_file("roots/tpm_aks.json"))
        self.assertFalse(layers.is_core_file("call/__init__.py"))
        self.assertFalse(layers.is_core_file("search.py"))

    def test_import_scan_sees_relative_and_absolute_imports(self):
        deps = layers.imports()
        self.assertIn("crypto", deps["balance"])          # from .crypto import ...
        self.assertIn("witness", deps["balance"])         # from . import witness
        self.assertIn("pricing", deps["route_selection"])
        self.assertIn("sms", deps["phone"])               # sub-package: from .. import sms
        self.assertNotIn("balance", deps["balance"])


if __name__ == "__main__":
    unittest.main()
