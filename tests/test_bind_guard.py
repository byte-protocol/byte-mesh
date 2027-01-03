"""Binding the TPM purse refuses while a BYTE node runs (task 7bad).

Dress rehearsal 5 (17.12.2026, task baf6): the PC purse was bound while the old network's node still ran; that node spent
the next number of the shared TPM counter and every payment of the PC failed afterwards («TPM counter is at 777, the purse
expects 776»). tools/tpm_helper/bind_purse.py now lists the running nodes and apps and stops before it reads anything.

python -X utf8 -m unittest tests.test_bind_guard -v
"""
import contextlib
import importlib.util
import io
import os
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(HERE, "tools", "tpm_helper", "bind_purse.py")


def load():
    sys.path.insert(0, os.path.dirname(TOOL))
    spec = importlib.util.spec_from_file_location("bind_purse_7bad", TOOL)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@unittest.skipUnless(sys.platform == "win32", "the TPM helper is Windows only")
class BindGuard(unittest.TestCase):
    def test_node_command_lines(self):
        m = load()
        for cmd in ("pythonw.exe -u -m mesh.node --config C:/Users/x/AppData/Roaming/BYTE/node/config.json",
                    "python -m mesh.node", "python C:/byte-mesh/mesh/node.py --config c.json"):
            self.assertTrue(m.NODE_CMD.search(cmd), cmd)
        for cmd in ("python -m mesh.nodes_tool", "python tools/tpm_helper/bind_purse.py --data d", "notepad node.txt"):
            self.assertFalse(m.NODE_CMD.search(cmd), cmd)

    def test_refuses_while_a_node_runs(self):
        m = load()
        m.running_nodes = lambda me=None: [(4242, "pythonw.exe -u -m mesh.node --config old-network/config.json")]
        sys_argv, sys.argv = sys.argv, ["bind_purse.py", "--data", os.path.join(HERE, "no-such-dir")]
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as e:
                m.main()
        finally:
            sys.argv = sys_argv
        self.assertEqual(e.exception.code, 2)
        self.assertIn("4242", out.getvalue())
        self.assertIn("Refused", out.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
