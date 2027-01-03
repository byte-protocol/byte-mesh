"""rounds.json without the archive's certificates (release watch run 15, task b2dd, release checklist R27/R13).

Measured on the owner's PC with 0.154 (31.12.2026 04:10): `Rounds.save` wrote rounds.json (8.9 MB: 4.4 MB certificates,
2.8 MB votes, 1.2 MB beacon history) about eight times a minute; the node process had written 2.8 GB in 101 minutes
(about 40 GB a day; the quiet laptop and entry point 1.6 MB a minute). Every certificate is in the archive
rounds_certs.jsonl already (`_archive`, read back by `_load_certs`), and the votes of a certified round are never used
again (`_due_here`). So the file carries a certificate only while its archive write failed, and the votes of rounds
without a certificate only; a restart holds the same certificates as before (the last KEEP_ROUNDS rounds also below
the checkpoint).
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import rounds as roundsmod  # noqa: E402
from tests.test_round_places import S, collect, holds, net_of  # noqa: E402


def saved(R):
    with open(R.path, encoding="utf-8") as f:
        return json.load(f)


def archive_rounds(R):
    try:
        with open(R.cert_path, encoding="utf-8") as f:
            return [int(json.loads(line)["cert"]["round"]["round"]) for line in f if line.strip()]
    except OSError:
        return []


class LeanRoundsFile(unittest.TestCase):
    def _certified(self):
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
        for R in Rs:
            self.assertEqual(R.settle(S), [], "the round opens, nobody mints an own view")
        cert = collect(Rs, 0)
        self.assertIsNotNone(cert, "the three chips certify round S")
        for R in Rs:
            self.assertTrue(holds(R, cert))
        return Rs, cert

    def test_a_certified_round_is_on_disk_once_in_the_archive_and_not_in_rounds_json(self):
        Rs, cert = self._certified()
        R = Rs[3]   # the node that saw everything but holds no chip: it took the certificate
        R.save()
        d = saved(R)
        self.assertEqual(archive_rounds(R), [S], "the archive holds the certificate once")
        self.assertEqual(d["certs"], {}, "rounds.json carries no copy of an archived certificate")
        self.assertNotIn(str(S), d["votes"], "the votes of a certified round are not written")
        self.assertEqual(R.unarchived, set())

    def test_votes_of_an_open_round_stay_on_disk(self):
        Rs, cert = self._certified()
        R = Rs[1]
        with R.lock:
            R._state(S + 3)   # a round still open: my voting state in it must survive a restart (one vote per slot)
        R.save()
        d = saved(R)
        self.assertIn(str(S + 3), d["votes"])
        self.assertNotIn(str(S), d["votes"])

    def test_a_restart_holds_the_same_certificates(self):
        Rs, cert = self._certified()
        R = Rs[2]
        R.save()
        R2 = roundsmod.Rounds(R.k)   # the same data dir: rounds.json (lean) + the archive
        self.assertIn(S, R2.certs)
        self.assertEqual(R2.digest(R2.certs[S]["round"]), R2.digest(cert["round"]))
        self.assertEqual(R2.settled, R.settled)

    def test_a_certificate_the_archive_refused_stays_in_rounds_json_until_it_works(self):
        g, nodes, Rs, places = net_of(lambda p: [p, p, p, p], placed=[0, 1, 2])
        R = Rs[3]
        good = R.cert_path
        R.cert_path = R.k.data_dir   # a directory: every append fails (a full or read-only disk in life)
        for X in Rs:
            X.settle(S)
        cert = collect(Rs, 0)
        self.assertTrue(holds(R, cert))
        self.assertEqual(R.unarchived, {S})
        R.save()
        self.assertIn(str(S), saved(R)["certs"], "the only copy on disk is rounds.json while the archive refuses")
        R2 = roundsmod.Rounds(R.k)
        self.assertIn(S, R2.certs, "a restart has it from rounds.json")
        R.cert_path = good
        self.assertTrue(R._archive(R.certs[S]), "the disk takes it again")
        self.assertEqual(R.unarchived, set())
        R.save()
        self.assertEqual(saved(R)["certs"], {})
        self.assertEqual(archive_rounds(R), [S])

    def test_a_rounds_json_of_0_154_with_certificates_and_no_archive_still_loads(self):
        Rs, cert = self._certified()
        R = Rs[0]
        R.save()
        d = saved(R)
        d["certs"] = {str(S): cert}   # the old shape: the certificate in rounds.json too
        with open(R.path, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.remove(R.cert_path)
        R2 = roundsmod.Rounds(R.k)
        self.assertIn(S, R2.certs)
        self.assertEqual(R2.digest(R2.certs[S]["round"]), R2.digest(cert["round"]))

    def test_the_lean_file_is_far_smaller(self):
        Rs, cert = self._certified()
        R = Rs[3]
        R.save()
        lean = os.path.getsize(R.path)
        fat = len(json.dumps({**saved(R), "certs": {str(S): cert}, "votes": {**saved(R)["votes"], str(S): Rs[1].votes[S]}}))
        self.assertLess(lean * 2, fat, f"one certified round: {lean} B lean against {fat} B with its certificate and votes")


if __name__ == "__main__":
    unittest.main()
