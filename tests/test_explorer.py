"""Explorer view (mesh/explorer.py): transactions, accounts, events and search from the node's own ledger.

python -m unittest tests.test_explorer -v
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from tests.test_address import make_config  # noqa: E402


class Explorer(unittest.TestCase):
    """PC -Wi-Fi- Ultrabook locally: a payment shows up on both sides with kind, direction, time and names."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        pc = make_config(o, "PC", 18690, connect=[{"host": "127.0.0.1", "port": 18671, "kind": "wifi"}])
        mac = make_config(o, "Ultrabook", 18691, listen=[{"host": "127.0.0.1", "port": 18671, "kind": "wifi"}])
        cls.k = {n: Node(p) for n, p in (("PC", pc), ("Ultrabook", mac))}
        cls.g = create_genesis("BYTE-explorer-test", [[x.account.id, 100_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(cls.g)
            x.online = True
            x.start()
        t0 = time.time()
        while time.time() - t0 < 30 and not all(len(x.topo) >= 2 and all(l.kbit for l in x.links.values())
                                                and x.links for x in cls.k.values()):
            time.sleep(0.3)
        cls.before = cls.k["PC"].explorer.view()   # empty: genesis only
        cls.t_pay = time.time()
        cls.k["PC"].pay(cls.k["Ultrabook"].signing_key.id, 2500)
        t0 = time.time()
        while time.time() - t0 < 15 and cls.k["Ultrabook"].ledger.balance() != 102_500:
            time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_1_genesis_only_before(self):
        v = self.before
        self.assertEqual([r["kind"] for r in v["tx"]], ["genesis", "genesis"])
        self.assertEqual(v["network"]["supply"], 200_000)
        self.assertEqual(v["me"]["balance"], 100_000)

    def test_2_payment_on_both_sides(self):
        for name, d in (("PC", "out"), ("Ultrabook", "in")):
            v = self.k[name].explorer.view()
            r = v["tx"][0]
            self.assertEqual((r["kind"], r["amount"], r["dir"], r["status"], r["fee"]), ("pay", 2500, d, "confirmed", 0), name)
            self.assertEqual((r["from_name"], r["to_name"]), ("PC", "Ultrabook"), name)
            self.assertGreaterEqual(r["t"], self.t_pay - 1, name)
            self.assertEqual(v["tx_mine"][0]["id"], r["id"])

    def test_3_accounts_and_network(self):
        v = self.k["PC"].explorer.view()
        bal = {a["name"]: a["balance"] for a in v["accounts"]}
        self.assertEqual(bal, {"PC": 97_500, "Ultrabook": 102_500})
        self.assertEqual(v["net"]["nodes"], 2)
        self.assertEqual(v["net"]["links"], 1)
        self.assertEqual(v["network"]["tx"], 3)
        # the count is what this device keeps (= status receipts), and the adopted checkpoint is named (task 909d, G12)
        self.assertEqual(v["network"]["tx"], len(self.k["PC"].ledger.redeemed))
        self.assertIn("checkpoint", v["network"])
        self.assertIsNone(v["network"]["checkpoint"])   # no checkpoint adopted in this lab network yet

    def test_4_search_by_id_and_account(self):
        pc = self.k["PC"]
        tid = pc.explorer.view()["tx"][0]["id"]
        f = pc.explorer.view({"q": tid[:6]})["found"]
        self.assertEqual(f["tx"][0]["id"], tid)
        f = pc.explorer.view({"q": self.k["Ultrabook"].account.id[:10]})["found"]
        self.assertEqual(f["accounts"][0]["name"], "Ultrabook")
        self.assertIn(tid, [r["id"] for r in f["tx"]])
        f = pc.explorer.view({"q": "ultrabook"})["found"]
        self.assertEqual(f["accounts"][0]["name"], "Ultrabook")
        self.assertEqual(pc.explorer.view({"q": "nothing-like-this"})["found"]["tx"], [])

    def test_5_time_survives_a_restart(self):
        pc = self.k["PC"]
        pc.explorer.saved_at = 0
        pc.explorer._save()
        with open(os.path.join(pc.data_dir, "explorer_seen.json")) as f:
            seen = json.load(f)["seen"]
        r = pc.explorer.view()["tx"][0]
        self.assertAlmostEqual(seen[r["rid"]], r["t"], places=3)

    def test_7_round_events_are_shown(self):
        """A settled round is the «block» of BYTE: the rule's round events reach the events list (task 6329, 26.12.2026:
        66 rounds had run and the Explorer's Events tab showed none of them)."""
        pc = self.k["PC"]
        pc.event("round", "Round 66 settled (certified): 2 relay(s) on the closing list, 2 reward receipt(s)",
                 round=66, how="certified")
        pc.event("round", "Round 67: no certificate yet, 1 of 2 places can verify my inputs (lap 0)", round=67, how="open")
        ev = [e for e in pc.explorer.view()["events"] if e.get("type") == "round"]
        self.assertTrue(ev, "round events missing in the explorer")
        self.assertEqual([e["round"] for e in ev], [66], "only the settled round, not the repeated waiting line")
        self.assertEqual(ev[0]["how"], "certified")
        self.assertIn("settled", ev[0]["text"])
        self.assertNotIn("fee_from", ev[0], "a round without fees names no fee source")
        # a round with a fee pot names where it came from (task a9ed): the name claims and renewals behind it
        src = {"claims": 1, "renewals": 0, "names": [{"name": "wanderer", "op": "claim", "amount": "500"}], "other": "0"}
        pc.event("round", "Round 65 settled (certified): fee pot", round=65, how="certified", issuance="10", fees="500", fee_from=src)
        e65 = [e for e in pc.explorer.view()["events"] if e.get("round") == 65]
        self.assertEqual((e65[0]["fees"], e65[0]["fee_from"]), ("500", src))
        pc.events[:] = [e for e in pc.events if e.get("round") != 65]
        for i in range(60):   # a phone that connects and disconnects all the time must not push the round out
            pc.event("connected", f"connected to BYTE-Test{i} over wifi")
        ev = pc.explorer.view()["events"]
        self.assertEqual([e["round"] for e in ev if e["type"] == "round"], [66], "round lost under 60 link events")
        self.assertLessEqual(len(ev), 40 + 20)
        # once the network runs, a round settled before its start (the device's log survives a restart from zero) is a
        # round of an earlier network and stays out; round 66 above was stamped before the test network's start too
        start = float(pc.rounds.start)
        pc.events.append({"t": start - 5, "type": "round", "text": "Round 76 settled (certified): old network", "round": 76, "how": "certified", "seq": 0})
        pc.events.append({"t": start + 5, "type": "round", "text": "Round 0 settled (certified): this network", "round": 0, "how": "certified", "seq": 0})
        with mock.patch("mesh.explorer._now", return_value=start + 20):
            ev = [e for e in pc.explorer.view()["events"] if e.get("type") == "round"]
        self.assertEqual([e["round"] for e in ev], [0], "rounds settled before this network's start must stay out once it runs")

    def test_6_api_answers(self):
        import threading
        import urllib.request
        from mesh.node import app_server
        pc = self.k["PC"]
        srv = app_server(pc)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        rq = urllib.request.Request("http://127.0.0.1:18690/api/explorer", data=json.dumps({"q": ""}).encode(),
                                    headers={"X-Byte-Token": "t", "Content-Type": "application/json"})
        v = json.loads(urllib.request.urlopen(rq, timeout=5).read())
        self.assertEqual(v["me"]["account"], pc.account.id)
        self.assertTrue(v["tx"])


if __name__ == "__main__":
    unittest.main()
