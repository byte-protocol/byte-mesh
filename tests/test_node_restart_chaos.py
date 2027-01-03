"""Restart chaos found on the owner's PC on 30.12.2026 (release watch run 12, task a316, checklist R13).

The PC node hung at 18:11: py-spy showed `_online_tick > propose > save > json.dump` writing rounds.json (7 MB) through the
pure-Python encoder for over an hour WHILE the round lock was held, 14 API threads waited in `status`/`equivocations`.
The desktop watchdog saw no answer and started a new `mesh.node` every ~45 s: 45 processes with one identity and one
data directory. Two fixes, each tested here:

- `mesh/single.py`: one node process per data directory; a second one stops with exit 3 before it loads anything.
- `Rounds.save`: the state is encoded under the round lock in one C call, the file is written after the lock; a slow
  disk no longer blocks readers, and an older state never overwrites a newer one.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from mesh import single  # noqa: E402
from tests.test_round_places import net_of  # noqa: E402

HOLD = ("import sys, time; sys.path.insert(0, sys.argv[1]); from mesh import single; "
        "f = single.hold(sys.argv[2]); print('held' if f else 'busy', flush=True); time.sleep(60)")


def holder_process(d):
    p = subprocess.Popen([sys.executable, "-c", HOLD, ROOT, d], stdout=subprocess.PIPE, text=True)
    line = p.stdout.readline().strip()
    return p, line


class OneProcessPerDataDir(unittest.TestCase):
    def test_second_process_is_refused_and_a_dead_one_frees_the_dir(self):
        with tempfile.TemporaryDirectory() as d:
            p, line = holder_process(d)
            try:
                self.assertEqual(line, "held")
                self.assertIsNone(single.hold(d), "a second holder of the same data dir")
                self.assertEqual(single.holder(d), p.pid, "the lock file names who holds the dir")
            finally:
                p.kill()   # like a crash or a power loss: no clean release
                p.wait()
            f = single.hold(d)
            self.assertIsNotNone(f, "the OS drops the lock with the process, a stale file never blocks a restart")
            f.close()

    def test_node_main_stops_with_exit_3_when_the_dir_is_taken(self):
        with tempfile.TemporaryDirectory() as d:
            data = os.path.join(d, "data")
            cfg = os.path.join(d, "config.json")
            with open(cfg, "w", encoding="utf-8") as f:
                json.dump({"data_dir": data, "name": "chaos-test", "app_port": 0}, f)
            p, line = holder_process(data)
            try:
                self.assertEqual(line, "held")
                t0 = time.time()
                r = subprocess.run([sys.executable, "-m", "mesh.node", "--config", cfg], cwd=ROOT,
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 3, r.stderr[-500:])
                self.assertIn("already used by another node process", r.stderr)
                self.assertLess(time.time() - t0, 30, "stops before loading the node")
                self.assertFalse(os.path.exists(os.path.join(data, "ledger.json")), "nothing of the node was built")
            finally:
                p.kill()
                p.wait()


class SaveOutsideTheRoundLock(unittest.TestCase):
    def _rounds(self, d):
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
        R = Rs[0]
        R.path = os.path.join(d, "rounds.json")
        return R

    def test_readers_get_the_lock_while_the_file_is_written(self):
        with tempfile.TemporaryDirectory() as d:
            R = self._rounds(d)
            writing, release = threading.Event(), threading.Event()
            real_replace = os.replace

            def slow_replace(a, b):   # a disk that takes its time (the PC: over an hour)
                if b == R.path:
                    writing.set()
                    release.wait(10)
                return real_replace(a, b)

            os.replace = slow_replace
            try:
                t = threading.Thread(target=R.save)
                t.start()
                self.assertTrue(writing.wait(10))
                got = R.lock.acquire(timeout=2)
                self.assertTrue(got, "a status reader waits for the round lock while the file is written")
                R.lock.release()
                release.set()
                t.join(10)
            finally:
                os.replace = real_replace
            with open(R.path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["network"], R.network)

    def test_an_older_state_never_overwrites_a_newer_one(self):
        with tempfile.TemporaryDirectory() as d:
            R = self._rounds(d)
            first_in, go = threading.Event(), threading.Event()
            real_replace = os.replace
            calls = []

            def ordered_replace(a, b):
                if b == R.path:
                    calls.append(R._save_seq)
                    if len(calls) == 1:
                        first_in.set()
                        go.wait(10)
                return real_replace(a, b)

            os.replace = ordered_replace
            try:
                R.settled = 1
                t1 = threading.Thread(target=R.save)
                t1.start()
                self.assertTrue(first_in.wait(10))
                R.settled = 2
                t2 = threading.Thread(target=R.save)   # encodes state 2, then waits for the writer of state 1
                t2.start()
                time.sleep(0.3)
                go.set()
                t1.join(10)
                t2.join(10)
            finally:
                os.replace = real_replace
            with open(R.path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["settled"], 2, "the newest state is on disk")
            R.settled = 3
            R._saved_seq = R._save_seq + 5   # pretend a newer state was written already
            R.save()
            with open(R.path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["settled"], 2, "a state older than the one on disk is dropped")


if __name__ == "__main__":
    unittest.main()
