"""Security audit 6373, node side, decisions of the owner built in task 3812 (26.12.2026).

 C3  FirstCheckpointTrust   the first checkpoint on trust comes from an OWN device only; a contact's body (with his own
                            stakes = his own committee) is checked like a stranger's and fails without the committee
 A1  WebReceipts            a receipt to a web user is final by the ledger's rules (certificate / online check), else an
                            offline payment: not in the figure the web wallet may spend, not spendable on
 E7  ExitBudget             the exit's upstream follows max_reply (Fetcher budget), upstream counts in the fair share,
                            destination threads are bounded per link (the excess gets an error, no silent drop)
 E6b ListenerBounds         handshakes in progress and open links are bounded per source address (loopback free)
 A6  OfflineFeeCoverage     an offline friend-request / submission fee must be covered by the payer's list balance
 F8  PairingOrigin          only the node's own port on loopback (and the shells' origin) may ask for a pairing
 C6  StakeForwarding        uncovered stake statements travel on only for accounts with money or a place here; the
                            statements taken from one link are bounded per window

python -I -X utf8 -c "import sys; sys.path.insert(0, '.'); import unittest; unittest.main(module='tests.test_security_3812_node', argv=['x', '-v'])"
"""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mesh import balance, internet_exit as ie, node as nodemod, notary, search_service as ssmod, units  # noqa: E402
from mesh.balance import Rejected, create_genesis, receipt_id, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey, seal  # noqa: E402
from mesh.link import pack  # noqa: E402
from mesh.webgate import WebGate  # noqa: E402
from test_address import make_config  # noqa: E402
from test_audit_dc24_relay import free_port, node  # noqa: E402
from test_fresh_node_checkpoint import Base as FreshBase, FakeNode as FreshFake, checkpoint_of  # noqa: E402
from test_net_security import FakeLink  # noqa: E402

U = units.UNITS_PER_BYTE


# ---------------------------------------------------------------- C3
class FirstCheckpointTrust(FreshBase):
    def test_contact_is_never_trusted_even_while_unanchored(self):
        M = self._fresh()
        n = FreshFake(M, own=("pc-dev",), contacts=("merchant",))
        self.assertTrue(M.unanchored())
        self.assertTrue(n._first_checkpoint_trusted("pc-dev"), "the owner's own device: taken while no checkpoint is held")
        self.assertFalse(n._first_checkpoint_trusted("merchant"), "a contact (scanned QR) is checked like everybody")
        self.assertFalse(n._first_checkpoint_trusted("stranger"))

    def test_merchants_checkpoint_with_his_own_committee_is_not_adopted(self):
        """The merchant hands the fresh node a body with his balance of 10^30 and his own stake: before 0.130 the node
        took it on trust (committee = him alone); now it fails the committee check like a stranger's."""
        M = self._fresh()
        merchant = SigningKey()
        n = FreshFake(M, own=(), contacts=(merchant.id,))
        l = FakeLink(merchant.id, "Shop")
        n.links = {l.id: l}
        cp = checkpoint_of(self.ref, 10_001, settled={self.funder.id: 1})
        cp["checkpoint"]["accounts"][merchant.id] = [10 ** 30, 0, 0]
        cp["checkpoint"]["stakes"] = [notary.sign_stake(merchant, self.net, 10 ** 29, 10_000 * notary.EPOCH_S)]
        n._checkpoint_msg(l, {"cert": cp})
        self.assertIsNone(M.checkpoint, "not adopted: no committee here certifies it, and the contact is no longer trusted")
        self.assertEqual(M.balance(merchant.id), 0)
        self.assertNotIn(merchant.id, M.stakes)
        self.assertFalse(n.after.is_set())
        # the own device's checkpoint is still taken (the fresh phone of task 5874)
        n2 = FreshFake(self._fresh(), own=("pc-dev",))
        pc = FakeLink("pc-dev", "PC")
        n2.links = {pc.id: pc}
        n2._checkpoint_msg(pc, {"cert": checkpoint_of(self.ref, 10_001, settled={self.funder.id: 1})})
        self.assertEqual(n2.ledger.checkpoint["checkpoint"]["epoch"], 10_001)


# ---------------------------------------------------------------- A1
class WebReceipts(unittest.TestCase):
    """A gateway that never starts (no sockets): receipts to its web user by the ledger's rules."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-3812-web-")
        self.gw = WebGate(make_config(self.folder, "GW", 18990, web_port=18991))
        self.payer, self.web = SigningKey(), SigningKey()
        g = create_genesis("BYTE-3812-web", [[self.gw.account.id, 1000 * U], [self.payer.id, 100 * U]])
        self.gw.set_genesis(g)
        self.net = g["network"]
        self.gw.web.touch(self.web.id, "Ann")
        self.gw.online = False

    def tearDown(self):
        self.gw.running = False
        shutil.rmtree(self.folder, ignore_errors=True)

    def receipt(self, amount, counter=0):
        return sign_receipt(self.payer, self.net, self.web.id, amount, counter)

    def test_offline_receipt_is_listed_but_not_available_and_not_spendable_on(self):
        q = self.receipt(40 * U)
        head = self.gw._for_member({"kind": "payment", "to": self.web.id, "receipt": q})[0]["head"]
        self.assertFalse(head["accepted"], head)
        self.assertEqual((head["reason"], head["state"]), ("offline", balance.OFFLINE))
        st = self.gw.member_state(self.web.id)
        self.assertEqual((st["balance"], st["pending"], st["total"]), (0, 40 * U, 40 * U), "shown apart, not spendable")
        chat = self.gw.web.chat(self.web.id)
        self.assertEqual(chat[-1]["state"], "offline")
        self.assertIn("not confirmed", chat[-1]["text"])
        # the web user cannot pass the unconfirmed money on
        on = sign_receipt(self.web, self.net, self.payer.id, 10 * U, 0)
        r = self.gw.member_send(self.web.id, on)
        self.assertFalse(r["accepted"], r)
        self.assertIn("available", r["text"])
        self.assertNotIn(receipt_id(on), self.gw.ledger.redeemed)
        # the same receipt again: still offline, counted once
        head2 = self.gw._for_member({"kind": "payment", "to": self.web.id, "receipt": q})[0]["head"]
        self.assertFalse(head2["accepted"])
        self.assertEqual(self.gw.member_state(self.web.id)["total"], 40 * U)

    def test_online_check_makes_it_final_and_the_money_spendable(self):
        self.gw.online = True
        q = self.receipt(40 * U)
        head = self.gw._for_member({"kind": "payment", "to": self.web.id, "receipt": q})[0]["head"]
        self.assertTrue(head["accepted"], head)
        self.assertEqual(head["state"], balance.SECURE)
        st = self.gw.member_state(self.web.id)
        self.assertEqual((st["balance"], st["pending"]), (40 * U, 0))
        on = sign_receipt(self.web, self.net, self.payer.id, 10 * U, 0)
        r = self.gw.member_send(self.web.id, on)
        self.assertTrue(r["accepted"], r)
        self.assertEqual(r["balance"], 30 * U)

    def test_with_confirmers_a_certificate_is_needed_then_the_tick_finalizes(self):
        self.gw.online = True
        led = self.gw.ledger
        q = self.receipt(40 * U)
        with mock.patch.object(led, "committee_active", return_value=True), \
                mock.patch.object(self.gw, "collect_cert", return_value=None) as asked:
            head = self.gw._for_member({"kind": "payment", "to": self.web.id, "receipt": q})[0]["head"]
        self.assertEqual(asked.call_count, 1, "the gateway asks the confirmers itself")
        self.assertFalse(head["accepted"])
        self.assertIn("certificate", head["text"])
        self.assertEqual(self.gw.member_state(self.web.id)["balance"], 0)
        self.assertIn(receipt_id(q), self.gw.web_waiting)
        # the certificate arrives by gossip later: the tick makes the payment final and flips the chat entry
        fake_cert = {"receipt": q, "epoch": led.now_epoch(), "votes": []}
        led.certs[receipt_id(q)] = fake_cert
        with mock.patch.object(led, "committee_active", return_value=True), \
                mock.patch.object(led, "_cert_for", side_effect=lambda c, r: c is fake_cert):
            self.gw._web_waiting_tick()
        st = self.gw.member_state(self.web.id)
        self.assertEqual((st["balance"], st["pending"]), (40 * U, 0))
        self.assertNotIn(receipt_id(q), self.gw.web_waiting)
        self.assertEqual(self.gw.web.chat(self.web.id)[-1]["state"], "received")

    def test_double_number_at_this_gateway_is_refused(self):
        self.gw.online = True
        q = self.receipt(40 * U)
        self.assertTrue(self.gw._for_member({"kind": "payment", "to": self.web.id, "receipt": q})[0]["head"]["accepted"])
        other = sign_receipt(self.payer, self.net, self.web.id, 41 * U, 0)   # same number, other content
        head = self.gw._for_member({"kind": "payment", "to": self.web.id, "receipt": other})[0]["head"]
        self.assertFalse(head["accepted"])
        self.assertEqual(self.gw.member_state(self.web.id)["total"], 40 * U)


# ---------------------------------------------------------------- E7
class ExitBudget(unittest.TestCase):
    def test_budget_follows_max_reply(self):
        f = nodemod.Node.exit_upstream_budget
        self.assertEqual(f(0), nodemod.EXIT_UPSTREAM_MAX, "no limit named: the hard ceiling")
        self.assertEqual(f(64 * 1024), nodemod.EXIT_UPSTREAM_MIN, "a small reply still gets the page itself")
        self.assertEqual(f(2 * 1024 * 1024), 16 * 1024 * 1024)
        self.assertEqual(f(100 * 1024 * 1024), nodemod.EXIT_UPSTREAM_MAX)
        self.assertGreater(nodemod.EXIT_UPSTREAM_MIN, ie.PAGE_MAX, "the main page always fits the budget")

    def test_fetcher_stops_at_its_budget(self):
        d = tempfile.mkdtemp(prefix="byte-3812-exit-")
        try:
            for name in ("a.bin", "b.bin", "c.bin"):
                with open(os.path.join(d, name), "wb") as fh:
                    fh.write(b"x" * 1000)
            f = ie.Fetcher(d, budget=1500)
            self.assertEqual(len(f.fetch("http://byte.internal/a.bin")[0]), 1000)
            self.assertEqual(len(f.fetch("http://byte.internal/b.bin")[0]), 500, "cut at what is left")
            with self.assertRaises(ie.BudgetExceeded):
                f.fetch("http://byte.internal/c.bin")
            self.assertEqual(f.fetched, 1500)
            with mock.patch.object(ie, "PARTS_PARALLEL", 1):   # one after the other: the second part is beyond the budget
                parts = ie.Fetcher(d, budget=1000).prefetch(["http://byte.internal/a.bin", "http://byte.internal/b.bin"])
            self.assertEqual(sorted(len(v[0]) if v else 0 for v in parts.values()), [0, 1000], "a part beyond the budget is left out")
            self.assertEqual(len(ie.Fetcher(d).fetch("http://byte.internal/a.bin")[0]), 1000, "no budget: as before")
        finally:
            shutil.rmtree(d, ignore_errors=True)


class ExitAccounting(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-3812-dest-")
        self.r = node(self.folder, "G", exit={"active": True, "free": True, "markup": 0, "price": 0, "direct_only": False})
        self.l = FakeLink(SigningKey().id, "S")
        self.r.links[self.l.id] = self.l

    def tearDown(self):
        self.r.running = False
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_upstream_bytes_count_in_the_fair_share_and_the_budget_is_handed_in(self):
        seen = {}

        def prepare(fetcher, url, form, requester=None):
            seen["budget"] = fetcher.budget
            fetcher.fetched += 5_000_000   # what the page and its pictures pulled from the internet
            return {"head": {"url": url, "original_bytes": 5_000_000, "form": form}, "content": b"z" * 1000}
        taken = []
        with mock.patch.object(ie, "prepare", side_effect=prepare), \
                mock.patch.object(self.r.fair, "take", side_effect=lambda key, n: taken.append((key, n))):
            self.r._destination(self.l, {"rid": "r1"}, {"request": {"kind": "web", "url": "http://example.org/", "form": "reader_mode"},
                                                       "reply_key": "00" * 32, "max_reply": 400 * 1024}, b"", 0, 10)
        self.assertEqual(seen["budget"], nodemod.Node.exit_upstream_budget(400 * 1024))
        self.assertEqual(len(taken), 1)
        self.assertGreater(taken[0][1], 5_000_000, "the link's share carries the exit's upstream, not only the reply")
        self.assertTrue(any(h.get("type") == "reply" for h, _ in self.l.sent))

    def dest_onion(self, rid):
        layer = {"type": "dest", "request": {"kind": "nothing"}, "reply_key": "00" * 32, "max_reply": 1000, "promised": 0, "bytes": 100_000}
        raw = seal(self.r.sealer.pub, pack(layer, b""), b"BYTE-onion")
        return {"type": "data", "rid": rid, "promised": 0, "bytes": 100_000}, raw

    def test_destination_threads_are_bounded_per_link_with_an_error_back(self):
        with self.r.lock:
            self.r._dest_busy[self.l.id] = nodemod.DEST_PER_LINK_MAX
        h, raw = self.dest_onion("full")
        self.r._data(self.l, h, raw)
        errs = [x for x, _ in self.l.sent if x.get("type") == "error"]
        self.assertEqual(len(errs), 1, self.l.sent)
        self.assertIn("busy", errs[0]["text"])
        self.assertEqual(self.r._dest_busy[self.l.id], nodemod.DEST_PER_LINK_MAX, "the refused one was not counted")
        with self.r.lock:
            self.r._dest_busy.pop(self.l.id, None)
        self.l.sent.clear()
        h, raw = self.dest_onion("ok")
        self.r._data(self.l, h, raw)
        end = time.time() + 5
        while self.l.id in self.r._dest_busy and time.time() < end:
            time.sleep(0.05)
        self.assertNotIn(self.l.id, self.r._dest_busy, "the count goes back when the request ended")
        self.assertTrue(self.l.sent, "the request itself was worked on (an answer went back)")


# ---------------------------------------------------------------- E6b
class ListenerBounds(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-3812-listen-")
        self.r = node(self.folder, "R")

    def tearDown(self):
        self.r.running = False
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_handshakes_per_address_are_bounded_and_freed(self):
        ip = "203.0.113.7"
        for _ in range(nodemod.HANDSHAKES_PER_IP_MAX):
            self.assertIsNone(self.r._inbound_refused(ip))
        why = self.r._inbound_refused(ip)
        self.assertIn("handshakes", why or "")
        self.r._say_inbound_refused(ip, why)
        self.r._say_inbound_refused(ip, why)
        self.assertEqual(len([e for e in self.r.events if e["type"] == "refused"]), 1, "said once per minute")
        self.r._handshake_done(ip)
        self.assertIsNone(self.r._inbound_refused(ip), "a finished handshake makes room")
        # another address is not touched by the first one's bound
        self.assertIsNone(self.r._inbound_refused("203.0.113.8"))

    def test_loopback_is_free_of_the_per_address_bound(self):
        for _ in range(nodemod.HANDSHAKES_PER_IP_MAX + 5):
            self.assertIsNone(self.r._inbound_refused("127.0.0.1"), "a dozen test nodes on one machine")
        self.assertIsNone(self.r._inbound_refused("::1"))

    def test_open_links_per_address_are_bounded(self):
        ip = "198.51.100.9"
        for i in range(nodemod.LINKS_PER_IP_MAX):
            l = FakeLink(SigningKey().id, f"N{i}", ip=ip)
            self.r.links[l.id] = l
        why = self.r._inbound_refused(ip)
        self.assertIn("links", why or "")
        self.assertEqual(self.r._handshakes.get(ip, 0), 0, "the refused handshake is not counted")
        self.assertIsNone(self.r._inbound_refused("198.51.100.10"), "other addresses are served")
        # one link of that address closes: room again
        next(iter(self.r.links.values())).open = False
        self.assertIsNone(self.r._inbound_refused(ip))

    def test_global_handshake_bound(self):
        with self.r.lock:
            self.r._handshakes = {f"10.0.{i // 250}.{i % 250}": 1 for i in range(nodemod.HANDSHAKES_MAX)}
        self.assertIn("handshakes in progress", self.r._inbound_refused("127.0.0.1") or "")

    def test_inbound_counts_the_handshake_out_after_new_link(self):
        ip = "192.0.2.4"
        self.assertIsNone(self.r._inbound_refused(ip))
        with mock.patch.object(self.r, "_new_link", return_value=False):
            self.r._inbound(object(), "wifi", (ip, 5000))
        self.assertEqual(self.r._handshakes.get(ip, 0), 0)


# ---------------------------------------------------------------- A6
class OfflineFeeCoverage(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-3812-fee-")
        self.r = node(self.folder, "R", contacts_only=True)
        self.rich, self.poor = SigningKey(), SigningKey()
        self.r.set_genesis(create_genesis("BYTE-3812-fee", [[self.r.account.id, 1000 * U], [self.rich.id, 100 * U], [self.poor.id, 1]]))
        self.net = self.r.ledger.g["network"]
        self.r.contact_book.set_profile(fee=10 * U)
        self.declines = []
        self.r._contact_try = lambda dev, type_, **kw: self.declines.append((type_, kw))

    def tearDown(self):
        self.r.running = False
        shutil.rmtree(self.folder, ignore_errors=True)

    def fee(self, key, nonce):
        return sign_receipt(key, self.net, self.r.account.id, 10 * U, 0, reference=nodemod.contactsmod.fee_reference(nonce))

    def take(self, key, nonce):
        with mock.patch.object(self.r.ledger, "accept", side_effect=Rejected("offline", "no chip: offline payment")):
            return self.r._take_fee(SigningKey().id, "Stranger", {"fee": self.fee(key, nonce), "nonce": nonce})

    def test_uncovered_offline_fee_drops_the_request_covered_one_is_taken(self):
        self.assertIs(self.take(self.poor, "n1"), False, "an empty key's fee pays nothing")
        self.assertEqual(self.declines[-1][0], "contact_decline")
        self.assertEqual(self.declines[-1][1]["reason"], "fee_refused")
        self.assertIn("not covered", self.declines[-1][1]["why"])
        got = self.take(self.rich, "n2")
        self.assertEqual(got["state"], "offline", "covered by the list: taken as an offline payment, as before")
        self.assertEqual(got["amount"], 10 * U)

    def test_search_submission_fee_needs_coverage_too(self):
        self.r.cfg["search_service"] = {"on": True, "title": "S", "handle": "s"}
        svc = ssmod.SearchService(self.r)
        card = {"size": 5}
        sid = "ab" * 16
        nonce = "x1"
        for key, ok in ((self.poor, False), (self.rich, True)):
            q = sign_receipt(key, self.net, self.r.account.id, ssmod.submit_price(5), 0, reference=ssmod.submit_reference(sid, nonce))
            with mock.patch.object(ssmod.sharesmod, "card_ok", return_value=True), \
                    mock.patch.object(ssmod.sharesmod, "card_share_id", return_value=sid), \
                    mock.patch.object(self.r.ledger, "accept", side_effect=Rejected("offline", "no chip: offline payment")), \
                    mock.patch.object(self.r.shares.store, "add_card"), \
                    mock.patch.object(self.r.crawler, "read_now", return_value={"pages": 1}):
                if ok:
                    res = svc.take_submit({"card": card, "sid": sid, "fee": q, "nonce": nonce})
                    self.assertEqual(res.get("payment"), "offline", res)
                else:
                    with self.assertRaises(ValueError) as cm:
                        svc.take_submit({"card": card, "sid": sid, "fee": q, "nonce": nonce})
                    self.assertIn("not covered", str(cm.exception))
                    self.assertEqual(svc.stats["submissions"], 0)


# ---------------------------------------------------------------- F8
class PairingOrigin(unittest.TestCase):
    def test_only_the_own_port_and_the_shells_origin(self):
        folder = tempfile.mkdtemp(prefix="byte-3812-origin-")
        try:
            port = free_port()
            r = node(folder, "R", app_port=port)
            srv = nodemod.app_server(r)
            try:
                ok = srv.RequestHandlerClass.origin_ok
                self.assertTrue(ok(None), "programs send no Origin")
                self.assertTrue(ok(f"http://127.0.0.1:{port}"))
                self.assertTrue(ok(f"http://localhost:{port}"))
                self.assertTrue(ok("https://app.byte.invalid"))
                self.assertFalse(ok("http://localhost:9999"), "another local web app")
                self.assertFalse(ok("http://127.0.0.1"), "port 80 is not the node")
                self.assertFalse(ok("http://localhost:1899"), "no prefix match")
                self.assertFalse(ok("http://evil.example"))
                self.assertTrue(ok("http://127.0.0.1:4711", own_port=4711))
            finally:
                srv.server_close()
                r.running = False
        finally:
            shutil.rmtree(folder, ignore_errors=True)


# ---------------------------------------------------------------- C6
class StakeForwarding(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="byte-3812-stake-")
        self.r = node(self.folder, "R")
        self.rich = SigningKey()
        self.r.set_genesis(create_genesis("BYTE-3812-stake", [[self.r.account.id, 1000 * U], [self.rich.id, 5 * U]]))
        self.net = self.r.ledger.g["network"]
        self.src, self.other = FakeLink(SigningKey().id, "Src"), FakeLink(SigningKey().id, "Other")
        self.r.links[self.src.id], self.r.links[self.other.id] = self.src, self.other
        self.t = int(self.r.ledger.clock()) - 1

    def tearDown(self):
        self.r.running = False
        shutil.rmtree(self.folder, ignore_errors=True)

    def forwarded(self):
        return [h for h, _ in self.other.sent if h.get("type") == "stake"]

    def test_uncovered_statement_of_an_empty_key_is_parked_but_not_forwarded(self):
        free = SigningKey()
        s = notary.sign_stake(free, self.net, 100 * U, self.t)
        self.r._stake_msg(self.src, {"recs": [s]})
        self.assertIn((free.id, self.t), self.r.ledger.stake_wait, "still parked: it returns when its money shows up")
        self.assertEqual(self.forwarded(), [], "4096 free keys per message no longer cost every node 4096 signature checks")
        # an account with money here (not enough yet for the stake) still travels on, as in task da90
        s2 = notary.sign_stake(self.rich, self.net, 100 * U, self.t)
        self.r._stake_msg(self.src, {"recs": [s2]})
        self.assertIn((self.rich.id, self.t), self.r.ledger.stake_wait)
        self.assertEqual(len(self.forwarded()), 1)
        self.assertEqual(self.forwarded()[0]["recs"], [s2])

    def test_place_holder_is_forwarded_too(self):
        free = SigningKey()
        s = notary.sign_stake(free, self.net, 100 * U, self.t)
        with mock.patch.object(self.r.rounds, "remembered_places", return_value={free.id: {"place": 1}}), \
                mock.patch.object(self.r.rounds, "on", True):
            self.r._stake_msg(self.src, {"recs": [s]})
        self.assertEqual(len(self.forwarded()), 1)

    def test_statements_per_link_and_window_are_bounded(self):
        keys = [SigningKey() for _ in range(6)]
        recs = [notary.sign_stake(k, self.net, 100 * U, self.t) for k in keys]
        with mock.patch.object(nodemod, "STAKE_LINK_MAX", 4):
            self.r._stake_msg(self.src, {"recs": recs})
            self.assertEqual(len([k for k in self.r.ledger.stake_wait if k[0] in {k.id for k in keys}]), 4, "the rest is dropped")
            self.assertEqual(len([e for e in self.r.events if e["type"] == "stake" and "dropped" in e["text"]]), 1)
            self.r._stake_msg(self.src, {"recs": recs})   # the same window: nothing more, nothing said again
            self.assertEqual(len([e for e in self.r.events if e["type"] == "stake" and "dropped" in e["text"]]), 1)
            self.src._stake_win[0] -= nodemod.STAKE_LINK_WINDOW_S + 1   # the window passed
            self.r._stake_msg(self.src, {"recs": recs[4:]})
            self.assertEqual(len([k for k in self.r.ledger.stake_wait if k[0] in {k.id for k in keys}]), 6)
        # another link has its own budget
        self.r._stake_msg(self.other, {"recs": [notary.sign_stake(SigningKey(), self.net, 100 * U, self.t)]})
        self.assertEqual(len([e for e in self.r.events if e["type"] == "stake" and "dropped" in e["text"]]), 1)


if __name__ == "__main__":
    unittest.main()
