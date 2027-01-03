"""tools/fleet/divergence.py: the divergence and stall alarm over several nodes' round certificates (R12, R32; task 0251).

Synthetic nodes only (data dirs written here, a phone's diag log as text, explorer events as dicts): the sources
ssh/adb/http are thin fetchers, their parsers are what this tests. The first real run over four devices is recorded in
docs/RELEASE-0.x.md (R12)."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import notary  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "divergence", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "fleet", "divergence.py"))
div = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(div)

NET = "ab" * 32


def body(r, relays=("a1", "b2", "c3"), seed="00"):
    return {"network": NET, "round": r, "seed": seed * 32, "relays": list(relays), "revealers": list(relays),
            "places": {}, "tickets": [], "stakes": {}, "fees": 0}


def cert(r, **kw):
    return {"round": body(r, **kw), "epoch": 1, "slot": "0.00", "votes": [{"v": 1}, {"v": 2}]}


def write_dir(path, certs, settled, events=()):
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "rounds_certs.jsonl"), "w", encoding="utf-8") as f:
        for c in certs[:-1]:
            f.write(json.dumps({"network": NET, "cert": c}) + "\n")
    with open(os.path.join(path, "rounds.json"), "w", encoding="utf-8") as f:
        json.dump({"settled": settled, "certs": {str(c["round"]["round"]): c for c in certs[-1:]}}, f)
    with open(os.path.join(path, "events.jsonl"), "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


class Sources(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_dir_reads_archive_and_current_file_and_dead_events(self):
        certs = [cert(r) for r in range(0, 5) if r != 3]
        write_dir(os.path.join(self.tmp.name, "a"), certs, settled=5,
                  events=[{"type": "round", "text": "Round 3: never certified, nothing minted; its messages are gone", "round": 3,
                           "first": 3, "how": "dead"}])
        v = div.read_dir("a", os.path.join(self.tmp.name, "a"))
        self.assertEqual(v["settled"], 5)
        self.assertEqual(sorted(r for r, e in v["rounds"].items() if e["how"] == "certified"), [0, 1, 2, 4])
        self.assertEqual(v["rounds"][3]["how"], "dead")
        self.assertEqual(v["rounds"][4]["digest"], notary.round_commitment(body(4)))
        self.assertEqual(v["rounds"][4]["relays"], 3)

    def test_dir_glob_and_missing(self):
        write_dir(os.path.join(self.tmp.name, "x", "data"), [cert(0)], settled=0)
        v = div.read_dir("x", os.path.join(self.tmp.name, "*", "data"))
        self.assertEqual(v["settled"], 0)
        with self.assertRaises(div.Unreachable):
            div.read_dir("y", os.path.join(self.tmp.name, "nowhere"))

    def test_phone_log_without_digest_and_with_digest(self):
        v = div.empty_view("phone")
        div.parse_diag_log(v, "\n".join([
            "[BYTE-Clove01 13:03:29] round: Round 174 settled (certified): 1 relay(s) on the closing list, 1 reward receipt(s), "
            "32000000000000000000.00 BYTE paid by the rule, 32000000000000000000.00 BYTE to me",
            "[BYTE-Clove01 13:10:34] round: Round 175: waiting for the chip places' certificate of its inputs (1 on the closing list, 0 ticket(s))",
            "[BYTE-Clove01 13:16:15] round: Round 175 settled (certified): 3 relay(s) on the closing list, 4 reward receipt(s), "
            "32000000000000000000.00 BYTE paid by the rule · digest 9538393a1ca1",
            "[BYTE-Clove01 13:20:00] round: Rounds 176-178 (3): never certified, nothing minted; a checkpoint covers it now",
            "[BYTE-Clove01 13:21:00] other: Round 999 settled (certified): not a round line",
        ]))
        self.assertEqual(v["rounds"][174], {"how": "certified", "digest": None, "relays": 1, "issuance": None})
        self.assertEqual(v["rounds"][175]["digest"], "9538393a1ca1")
        self.assertEqual(v["rounds"][175]["relays"], 3)
        self.assertEqual([v["rounds"][r]["how"] for r in (176, 177, 178)], ["dead"] * 3)
        self.assertNotIn(999, v["rounds"])
        self.assertEqual(v["settled"], 178)

    def test_explorer_events_with_digest_field(self):
        v = div.empty_view("n")
        div.take_event(v, {"type": "round", "text": "Round 7 settled (certified): 2 relay(s) on the closing list, 3 reward receipt(s)",
                           "round": 7, "how": "certified", "relays": 2, "digest": "ff" * 32, "issuance": "32"})
        div.take_event(v, {"type": "round", "text": "Round 8: no chip place and no stake took part, nothing to mint", "round": 8, "how": "empty"})
        div.take_event(v, {"type": "pay", "text": "Round 9 settled (certified): 2 relay(s)"})
        self.assertEqual(v["rounds"][7]["digest"], "ff" * 32)
        self.assertEqual(v["rounds"][7]["issuance"], "32")
        self.assertEqual(v["rounds"][8]["how"], "empty")
        self.assertNotIn(9, v["rounds"])

    def test_certificate_wins_over_an_older_dead_line(self):
        v = div.empty_view("n")
        div.take_event(v, {"type": "round", "text": "Round 3: never certified, nothing minted; its messages are gone", "round": 3, "how": "dead"})
        div.take_cert(v, cert(3))
        self.assertEqual(v["rounds"][3]["how"], "certified")


class Compare(unittest.TestCase):
    def views(self, *specs):
        out = []
        for name, certs, settled, extra in specs:
            v = div.empty_view(name)
            for c in certs:
                div.take_cert(v, c)
            v["settled"] = settled
            v.update(extra)
            out.append(v)
        return out

    def test_agree(self):
        a, b = self.views(("a", [cert(r) for r in range(5)], 4, {}), ("b", [cert(r) for r in range(5)], 4, {}))
        res = div.compare([a, b])
        self.assertEqual((res["compared"], res["divergent"], res["stalled"]), (5, [], []))
        self.assertEqual(div.verdict_exit(res, []), 0)
        self.assertEqual(div.verdict_exit(res, [("c", "down")]), 1)

    def test_different_body_is_divergence(self):
        a, b = self.views(("a", [cert(r) for r in range(5)], 4, {}),
                          ("b", [cert(r) if r != 3 else cert(3, seed="11") for r in range(5)], 4, {}))
        res = div.compare([a, b])
        self.assertEqual([d["round"] for d in res["divergent"]], [3])
        self.assertTrue(res["divergent"][0]["why"][0].startswith("digest"))
        self.assertEqual(div.verdict_exit(res, []), 2)

    def test_short_digest_of_a_phone_compares_with_the_full_one(self):
        a, = self.views(("a", [cert(3)], 3, {}))
        p = div.empty_view("phone")
        full = notary.round_commitment(body(3))
        div.parse_diag_log(p, f"[x 1:00:00] round: Round 3 settled (certified): 3 relay(s) on the closing list, 1 reward receipt(s), 1 BYTE paid by the rule · digest {full[:12]}")
        self.assertEqual(div.compare([a, p])["divergent"], [])
        q = div.empty_view("phone2")
        div.parse_diag_log(q, "[x 1:00:00] round: Round 3 settled (certified): 3 relay(s) on the closing list, 1 reward receipt(s), 1 BYTE paid by the rule · digest 000000000000")
        self.assertEqual([d["round"] for d in div.compare([a, q])["divergent"]], [3])

    def test_island_certified_alone_against_dead_and_relay_count(self):
        a, = self.views(("a", [cert(r) for r in range(4)], 5, {}))
        div.take_event(a, {"type": "round", "text": "Round 4: never certified, nothing minted; its messages are gone", "round": 4, "how": "dead"})
        island = div.empty_view("island")
        div.parse_diag_log(island, "\n".join([
            "[i 1:00:00] round: Round 3 settled (certified): 1 relay(s) on the closing list, 1 reward receipt(s), 32 BYTE paid by the rule, 32 BYTE to me",
            "[i 1:10:00] round: Round 4 settled (certified): 1 relay(s) on the closing list, 1 reward receipt(s), 32 BYTE paid by the rule, 32 BYTE to me"]))
        res = div.compare([a, island])
        self.assertEqual([d["round"] for d in res["divergent"]], [3, 4])
        self.assertIn("relays a:3, island:1", res["divergent"][0]["why"])
        self.assertIn("class a:dead, island:certified", res["divergent"][1]["why"])
        self.assertEqual(div.verdict_exit(res, []), 2)

    def test_gaps_are_listed_not_divergence(self):
        a, b = self.views(("a", [cert(r) for r in range(6)], 5, {}), ("b", [cert(r) for r in (0, 1, 2, 5)], 5, {}))
        res = div.compare([a, b])
        self.assertEqual(res["divergent"], [])
        self.assertEqual(res["gaps"], {"b": [3, 4]})
        self.assertEqual(div.verdict_exit(res, []), 0)

    def test_stall_behind_the_best_node_or_behind_its_own_clock(self):
        a, b = self.views(("a", [cert(r) for r in range(10)], 9, {}), ("b", [cert(r) for r in range(5)], 4, {}))
        res = div.compare([a, b], lag=3)
        self.assertEqual(res["stalled"], ["b"])
        self.assertEqual(div.verdict_exit(res, []), 3)
        self.assertEqual(div.compare([a, b], lag=5)["stalled"], [])
        c, = self.views(("c", [cert(r) for r in range(5)], 4, {"round": 20}))
        self.assertEqual(div.compare([c, b])["stalled"], ["c"])

    def test_supply_differs_on_the_same_settled_round(self):
        a, b = self.views(("a", [cert(r) for r in range(3)], 2, {"supply": "96"}), ("b", [cert(r) for r in range(3)], 2, {"supply": "64"}))
        res = div.compare([a, b])
        self.assertEqual(len(res["divergent"]), 1)
        self.assertTrue(res["divergent"][0]["why"][0].startswith("supply"))

    def test_main_table_log_and_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_dir(os.path.join(tmp, "a"), [cert(r) for r in range(4)], 3)
            write_dir(os.path.join(tmp, "b"), [cert(r) if r != 2 else cert(2, seed="22") for r in range(4)], 3)
            log = os.path.join(tmp, "log.jsonl")
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = div.main(["--node", f"a=dir:{os.path.join(tmp, 'a')}", "--node", f"b=dir:{os.path.join(tmp, 'b')}",
                                 "--node", f"c=dir:{os.path.join(tmp, 'nowhere')}", "--log", log])
            self.assertEqual(code, 2)
            text = buf.getvalue()
            self.assertIn("DIVERGENCE round 2", text)
            self.assertIn("c          UNREACHABLE", text)
            with open(log, encoding="utf-8") as f:
                line = json.loads(f.read().strip())
            self.assertEqual((line["exit"], line["divergent"], line["unreachable"]), (2, [2], ["c"]))
            self.assertEqual(line["nodes"]["a"]["settled"], 3)


if __name__ == "__main__":
    unittest.main()
