"""A real node without a `listen` key listens for neighbours anyway (task 2e51, 25.12.2026).

The desktop shell (byte-app platforms/desktop node_run.rs new_config) never wrote `listen`, so the PC node accepted no
neighbour on 8481 and sent no nearby beacon (nearby._beacon needs the port): the laptop on the PC's own hotspot linked
to it only over the p2p internet path, which dropped every few minutes and took up to 14 min after a restart. main()
adds node.DEFAULT_LISTEN when the key is missing and saves the config; an explicit list (also []) stays.

python -I -X utf8 -m unittest discover -s tests -p test_listen_default.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import node as nodemod  # noqa: E402


class ListenDefault(unittest.TestCase):
    def test_missing_key_gets_the_default(self):
        cfg = {"name": "x"}
        self.assertTrue(nodemod.ensure_listen(cfg))
        self.assertEqual(cfg["listen"], [{"host": "0.0.0.0", "port": 8481, "kind": "wifi"}])
        self.assertIsNot(cfg["listen"][0], nodemod.DEFAULT_LISTEN, "a copy, the constant stays untouched")

    def test_explicit_lists_stay(self):
        for lst in ([], [{"host": "127.0.0.1", "port": 19501, "kind": "wifi"}]):
            cfg = {"listen": list(lst)}
            self.assertFalse(nodemod.ensure_listen(cfg))
            self.assertEqual(cfg["listen"], lst)

    def test_default_is_what_the_phone_and_the_laptop_use(self):
        """The Android app and the laptop config listen on 0.0.0.0:8481 kind wifi; nearby._beacon reads the first
        wifi/lan port, dialback_ports tells it in the hello."""
        d = nodemod.DEFAULT_LISTEN
        self.assertEqual((d["host"], d["port"], d["kind"]), ("0.0.0.0", 8481, "wifi"))


if __name__ == "__main__":
    unittest.main()
