"""31.12.2026 (task 4357, 0.164): «No round paid for 2 hours» again, and offline payments that never confirm. The real network
stood from round 344 on: two chip places (the phone C, cut off on 29.12. and certified alone since, with a lone checkpoint;
the tethering phone, on a build of 25.12. until 13:23) held ledgers without the money of the others, so their bodies named
one staker (themselves) while the PC's and phone A's named three; every place refused every other body over «stakes», and
with four places the two of one view were never two thirds. Nothing healed, because a node under its own checkpoint never
replaces a round and never passes the majority's checkpoint with the committee it derives from its own list.

Island healing: every place notes WHOSE bodies carried WHICH stake view (rounds.note_view, one voice per chip place). A
place whose own view is held by fewer places than another view in each of the last VIEW_ROUNDS open rounds - and that other
view by at least two places - is the minority: it starts its ledger over from the network's certificates (node.resync:
ledger and archive set aside as *.island-<stamp>, the own vault counter kept, the own stake statements parked until their
money is back, the beacon and the open rounds kept) and asks every neighbour for its pages and the certified history
(ledger_ask, checkpoint_ask). The majority (2 of 2, 2 of 3 ...) never resyncs; a tie never does.

Waiting payments: the recipient asks a LINKED payer for its purse history (history_ask) every five minutes; before, only the
payment itself carried the history once, and a recipient that had missed an older receipt waited for ever.
python -I -X utf8 -m unittest discover -s tests -p test_island_resync.py
"""
import json
import os
import sys
import threading
import time
import unittest
import unittest.mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh import notary, rounds as roundsmod  # noqa: E402
from mesh import node as nodemod  # noqa: E402
from mesh.balance import Ledger  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE as B  # noqa: E402
from tests.test_audit_gaps import FakeNode, fund, genesis  # noqa: E402
from tests.test_round_places import S, net_of  # noqa: E402


def statement(R, key, amount):
    t = R.round_start(S) - notary.EPOCH_S
    return notary.sign_stake(key, R.network, amount, t)


def split_network(staked_on):
    """Three chip places (0, 1, 2) of one network; a staker's statement is covered only on the nodes in `staked_on`, so
    those hold the stake view {staker} and the others {}. Every place proposes round S and the others prevote (or not)."""
    g, nodes, Rs, places = net_of(lambda pairs: [pairs, pairs, pairs], [0, 1, 2])
    staker = SigningKey()
    st = statement(Rs[0], staker, 7 * B)
    for i in staked_on:
        fund(nodes[i].ledger, staker.id, 10 * B)
    for i, x in enumerate(nodes):
        x.ledger.take_stake(st)   # parked where the money is not (balance.take_stake: _park_stake)
    for R in Rs:
        R.settle(S)
    # in slot order (a place never acts below the slot it acted in last): propose, the others prevote, the next slot
    order = sorted(range(len(Rs)), key=lambda i: roundsmod.slot_order(Rs[i].slot_key(S, nodes[i].account.id, Rs[i].lap(S))))
    for i in order:
        P = Rs[i]
        prop = P.propose(S)
        assert prop is not None, i
        for R in Rs:
            if R is not P:   # as the node does (node._vote_ask -> Rounds.answer): the view is noted, then the prevote decided
                R.answer(S, {"body": prop["body"], "slot": prop["slot"], "pv": prop["pv"]})
    return g, nodes, Rs, places


def more_rounds(Rs, n):
    """The views of round S again for rounds S-1 .. S-n (the same proposers, the same views): the test of VIEW_ROUNDS."""
    for R in Rs:
        with R.lock:
            by = R.views[S]
            for k in range(1, n + 1):
                R.views[S - k] = {key: set(ps) for key, ps in by.items()}
                R.open.setdefault(S - k, dict(R.open[S], round=S - k))


class StakeViews(unittest.TestCase):
    def test_every_place_notes_the_view_of_every_proposer(self):
        g, nodes, Rs, places = split_network(staked_on=[0, 1])
        for R in Rs:
            by = R.views[S]
            self.assertEqual(sum(len(p) for p in by.values()), 3, "three proposer places noted")
            self.assertEqual(len(by), 2, "two stake views: {staker} and {}")
        key_staked = Rs[0].stakes_key(Rs[0].open[S]["stakes"])
        key_empty = Rs[2].stakes_key({})
        self.assertEqual(Rs[2].views[S][key_staked], {places[nodes[0].account.id], places[nodes[1].account.id]})
        self.assertEqual(Rs[2].views[S][key_empty], {places[nodes[2].account.id]})
        self.assertEqual(Rs[0].stakes_key({"a": 1, "b": 2}), Rs[0].stakes_key({"b": 2, "a": 1}), "order-free")
        self.assertNotEqual(Rs[0].stakes_key({"a": 1}), Rs[0].stakes_key({"a": 2}))

    def test_the_minority_place_knows_it_after_three_rounds_the_majority_never(self):
        g, nodes, Rs, places = split_network(staked_on=[0, 1])
        for R in Rs:
            self.assertIsNone(R.minority_view(), "one round says nothing yet")
        more_rounds(Rs, 2)
        m = Rs[2].minority_view()
        self.assertIsNotNone(m, "the place with the empty view is the minority: 1 against 2 in three rounds")
        self.assertEqual((m["mine"], m["others"]), (1, 2))
        self.assertEqual(m["rounds"], [S - 2, S - 1, S])
        self.assertEqual(set(m["places"]), {places[nodes[0].account.id], places[nodes[1].account.id]})
        self.assertIsNone(Rs[0].minority_view(), "the majority never resyncs")
        self.assertIsNone(Rs[1].minority_view())

    def test_a_tie_or_a_single_other_place_says_nothing(self):
        g, nodes, Rs, places = split_network(staked_on=[0])   # 1 against 2: the staked place is the minority
        more_rounds(Rs, 2)
        self.assertIsNotNone(Rs[0].minority_view())
        self.assertIsNone(Rs[1].minority_view())
        # a tie: two places of each view (a fourth place would be needed; here the third place's view is removed)
        for R in Rs:
            with R.lock:
                for s in (S - 2, S - 1, S):
                    by = R.views[s]
                    key_empty = R.stakes_key({})
                    by[key_empty] = set(list(by[key_empty])[:1])
                    key_staked = next(k for k in by if k != key_empty)
                    by[key_staked] = set(list(by[key_staked])[:1])
        self.assertIsNone(Rs[0].minority_view(), "1 against 1: nobody moves")
        self.assertIsNone(Rs[1].minority_view())

    def test_a_certified_round_drops_out_and_the_view_heals_with_the_ledger(self):
        g, nodes, Rs, places = split_network(staked_on=[0, 1])
        more_rounds(Rs, 2)
        self.assertIsNotNone(Rs[2].minority_view())
        # the minority's ledger gets the money (as the resync brings it): its own view is the majority's now
        fund(nodes[2].ledger, next(iter(nodes[0].ledger.stakes)), 10 * B)
        nodes[2].ledger.retry_stakes()
        self.assertEqual(nodes[2].ledger.reward_stakes(Rs[2].epoch(S)), nodes[0].ledger.reward_stakes(Rs[0].epoch(S)))
        self.assertIsNone(Rs[2].minority_view(), "the same view as the two others: no minority any more")


class ViewsBeforeTheAnswer(unittest.TestCase):
    def test_a_body_behind_my_slot_or_with_a_forged_prevote_is_noted_or_not(self):
        g, nodes, Rs, places = net_of(lambda pairs: [pairs, pairs, pairs], [0, 1, 2])
        for R in Rs:
            R.settle(S)
        order = sorted(range(3), key=lambda i: roundsmod.slot_order(Rs[i].slot_key(S, nodes[i].account.id, Rs[i].lap(S))))
        first, last = order[0], order[-1]
        late = Rs[last].propose(S)   # the last slot acts first here: every earlier slot is «behind» for it now
        prop = Rs[first].propose(S)
        self.assertIsNone(Rs[last].prevote_for(S, prop["body"], prop["pv"], prop["slot"]), "behind my slot: no prevote")
        before = {k: set(v) for k, v in Rs[last].views.get(S, {}).items()}
        Rs[last].answer(S, {"body": prop["body"], "slot": prop["slot"], "pv": prop["pv"]})
        key = Rs[last].stakes_key(prop["body"]["stakes"])
        self.assertIn(places[nodes[first].account.id], Rs[last].views[S][key], "the view is noted before the answer is refused")
        # a forged prevote (another body's digest) plants nothing
        forged = dict(prop["pv"], commitment="00" * 32)
        other = {a: 1 for a in prop["body"]["stakes"]} or {"x": 1}
        body2 = dict(prop["body"], stakes={nodes[0].account.id: 5})
        Rs[last].answer(S, {"body": body2, "slot": prop["slot"], "pv": forged})
        self.assertNotIn(Rs[last].stakes_key(body2["stakes"]), Rs[last].views[S], "an unsigned view counts nothing")


class ResyncRounds(unittest.TestCase):
    def test_the_archive_goes_aside_the_beacon_and_the_open_rounds_stay(self):
        g, nodes, Rs, places = split_network(staked_on=[0, 1])
        R = Rs[2]
        with open(R.cert_path, "w", encoding="utf-8") as f:
            f.write(json.dumps({"round": {"round": 1, "network": R.network}}) + "\n")
        R.certs[1] = {"round": {"round": 1, "network": R.network}}
        R.paid_total = 5
        msgs_before = dict(R.msgs)
        out = R.resync_rounds("20261231-150000")
        self.assertEqual(out["moved"], ["rounds_certs.jsonl"])
        self.assertTrue(os.path.exists(R.cert_path + ".island-20261231-150000"), "set aside, never deleted")
        self.assertFalse(os.path.exists(R.cert_path))
        self.assertEqual(R.certs, {})
        self.assertEqual(R.paid_total, 0)
        self.assertEqual(R.msgs, msgs_before, "the beacon memory stays: the committees of the open rounds need it")
        self.assertIn(S, R.open, "the open rounds stay: this place prevotes their bodies after the resync")
        self.assertEqual(R.views, {})


class FakeLink:
    def __init__(self, name, account=None, kind="wifi"):
        self.id = name + "-link"
        self.peer = {"id": name + "-peer", "name": name, "account": account, "kind": kind}
        self.sent = []
        self.open = True

    def send(self, header, inner=None):
        self.sent.append(header)


class NodeStub:
    """What node.resync, _resync_check, _ledger_ask_msg, _history_ask_msg and _ask_history_for_waiting touch of a Node."""
    resync = nodemod.Node.resync
    resync_state = nodemod.Node.resync_state
    _resync_check = nodemod.Node._resync_check
    island_by_acks = nodemod.Node.island_by_acks
    island_by_foreign = nodemod.Node.island_by_foreign   # the third trigger (0.184, task 7f64): the stub lacked it since
    behind_neighbours = lambda self: []   # no linked neighbour runs a newer node here: the version-mix trigger stays out of these tests
    _resync_path = nodemod.Node._resync_path
    _ledger_ask_msg = nodemod.Node._ledger_ask_msg
    _history_ask_msg = nodemod.Node._history_ask_msg
    _ask_history_for_waiting = nodemod.Node._ask_history_for_waiting

    def __init__(self, g, data_dir):
        self.g, self.data_dir = g, data_dir
        self.account = SigningKey()
        self.cfg = {}
        self.ledger = Ledger(g, self.account, bindings={})
        self.rounds = roundsmod.Rounds(self)
        self._save_lock = threading.Lock()
        self._journal_f = None
        self._journal = {"gen": "x"}
        self.stake_parked_by = {"l": 1}
        self._cp_epoch = 7
        self._cp_asked = time.time()
        self.links = {}
        self.events, self.saved, self.synced = [], [], []
        self._ledger_sent = {}
        self.running = True

    # the Node pieces the stub stands in for
    def _load_ledger(self):
        self.ledger = Ledger(self.g, self.account, bindings={})

    def save_ledger(self, full=False):
        self.saved.append(full)

    def _wire_places(self):
        self.ledger.places_hook = self.rounds.remembered_places

    def _ledger_sync(self, l, kind):
        self.synced.append((l.id, kind))

    def event(self, kind, text, **kw):
        self.events.append((kind, text, kw))

    def _gossip(self, header, skip=None):
        pass

    def _spread(self, receipts, except_id=None):
        pass


class Resync(unittest.TestCase):
    def setUp(self):
        self.g = genesis()
        self.fake = FakeNode(self.g)
        self.n = NodeStub(self.g, self.fake.data_dir)

    def test_resync_keeps_the_counter_and_the_own_stake_and_asks_every_neighbour(self):
        n = self.n
        data = n.data_dir
        with open(os.path.join(data, "ledger.json"), "w") as f:
            f.write("{}")
        with open(os.path.join(data, "ledger-abc.journal"), "w") as f:
            f.write("")
        with open(n.rounds.cert_path, "w") as f:
            f.write("")
        fund(n.ledger, n.account.id, 100 * B)
        n.ledger.counter = 17
        st = notary.sign_stake(n.account, n.ledger.network, 50 * B, n.ledger.clock() - 10)
        self.assertTrue(n.ledger.take_stake(st))
        a, b = FakeLink("A"), FakeLink("B")
        n.links = {a.id: a, b.id: b}
        out = n.resync("the test says so")
        self.assertTrue(out["ok"])
        self.assertEqual(out["counter"], 17)
        self.assertEqual(sorted(out["moved"]), ["ledger-abc.journal", "ledger.json", "rounds_certs.jsonl"])
        stamp = out["stamp"]
        for name in ("ledger.json", "ledger-abc.journal", "rounds_certs.jsonl"):
            self.assertTrue(os.path.exists(os.path.join(data, f"{name}.island-{stamp}")), name)
            self.assertFalse(os.path.exists(os.path.join(data, name)), name)
        self.assertEqual(n.ledger.counter, 17, "a number is never signed twice: the own vault counter survives")
        self.assertEqual(n.ledger.balance(n.account.id), 0, "the island's money is gone: it exists in nobody else's list")
        self.assertIn((n.account.id, st["t"]), n.ledger.stake_wait, "the own statement waits for its money")
        self.assertEqual(n.ledger.places_hook, n.rounds.remembered_places)
        self.assertEqual(n.stake_parked_by, {})
        self.assertIsNone(n._cp_epoch)
        self.assertEqual(n._cp_asked, 0)
        self.assertEqual(n._journal["gen"], None)
        self.assertIn(True, n.saved, "a full snapshot of the new ledger")
        for l in (a, b):
            self.assertEqual([h["type"] for h in l.sent], ["ledger_ask", "checkpoint_ask"])
            self.assertEqual(l.sent[1], {"type": "checkpoint_ask", "since": -1, "have": []})
        with open(n._resync_path(), encoding="utf-8") as f:
            state = json.load(f)
        self.assertEqual((state["n"], state["counter"], state["why"]), (1, 17, "the test says so"))
        self.assertTrue(any(e[0] == "resync" and "counter 17 kept" in e[1] and "3 file(s)" in e[1] for e in n.events), n.events)
        # a second one counts up
        n.resync("again")
        with open(n._resync_path(), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["n"], 2)

    def test_resync_keeps_the_vote_memory_so_the_device_never_votes_twice(self):
        """31.12.2026 18:43 (release watch run 20): the PC and the LTE phone resynced and were slashed within a minute for
        «two versions of one payment»: the fresh list had no memory of the votes the device had given (ledger.json
        `voted`, `cp_voted` went aside with the list). One vote per slot per epoch is the device's promise."""
        n = self.n
        n.ledger.voted["rid1@5"] = "c1"
        n.ledger.voted["rid2@6"] = "c2"
        n.ledger.cp_voted["cp:5"] = "d5"
        out = n.resync("test")
        self.assertTrue(out["ok"])
        self.assertEqual(n.ledger.voted, {"rid1@5": "c1", "rid2@6": "c2"}, "the fresh list remembers every vote given")
        self.assertEqual(n.ledger.cp_voted, {"cp:5": "d5"})
        self.assertTrue(n.saved and n.saved[-1], "saved in full: the records are in the snapshot of the new list")

    def test_the_check_waits_for_the_boot_grace_the_minority_and_the_rate_limit(self):
        n = self.n
        calls = []
        n.rounds.minority_view = lambda: {"mine": 1, "others": 2, "rounds": [5, 6, 7], "places": ["p1", "p2"]}
        n.resync = lambda why: calls.append(why) or {"ok": True}
        self.assertIsNone(n._resync_check(), "the first tick of a run: nothing (boot grace)")
        n._resync_first_tick = time.time() - nodemod.RESYNC_BOOT_S - 1
        n._resync_checked = 0
        self.assertEqual(n._resync_check(), {"ok": True})
        self.assertEqual(len(calls), 1)
        self.assertIn("1 place(s), another one by 2 in rounds 5-7", calls[0])
        n._resync_checked = 0
        with open(n._resync_path(), "w") as f:
            json.dump({"t": time.time(), "n": 1}, f)
        self.assertIsNone(n._resync_check(), "once in RESYNC_MIN_S")
        with open(n._resync_path(), "w") as f:
            json.dump({"t": time.time() - nodemod.RESYNC_MIN_S - 1, "n": 1}, f)
        n._resync_checked = 0
        n.rounds.minority_view = lambda: None
        self.assertIsNone(n._resync_check(), "no minority, no resync")
        n.cfg["resync_auto"] = False
        n.rounds.minority_view = lambda: {"mine": 1, "others": 2, "rounds": [5, 6, 7], "places": []}
        n._resync_checked = 0
        self.assertIsNone(n._resync_check(), "switched off by the owner")
        self.assertEqual(len(calls), 1)
        self.assertFalse(n.resync_state()["auto"])

    def test_two_places_that_park_my_stake_for_a_round_while_nothing_certifies_make_me_resync(self):
        """Release watch run 20 (31.12.2026): five places, four stake views, no view a majority (minority_view None),
        no round certified from 361 on. The second trigger: the chip places answer my newest statement with «parked»
        (stake_ack) for a whole round while my own list covers it, and the rounds are stuck."""
        n = self.n
        calls = []
        n.rounds.minority_view = lambda: None
        n.resync = lambda why: calls.append(why) or {"ok": True}
        n._resync_first_tick = time.time() - nodemod.RESYNC_BOOT_S - 1
        places = {"accA": "A:1", "accB": "A:2"}
        n.rounds.place_of = lambda a: places.get(a)
        n.rounds.stuck = lambda r=None: nodemod.ISLAND_ACK_STUCK
        la, lb, lc = FakeLink("p1", account="accA"), FakeLink("p2", account="accB"), FakeLink("p3", account="nochip")
        n.links = {la.id: la, lb.id: lb, lc.id: lc}
        old = time.time() - n.rounds.round_s - 1
        n.stake_parked_by = {la.id: ("p1", old), lb.id: ("p2", old), lc.id: ("p3", old)}
        n._resync_checked = 0
        self.assertIsNone(n._resync_check(), "no own statement in my list (parked myself after a resync): no island")
        n.ledger.stakes[n.account.id] = [{"t": 1234, "amount": 5}]
        n._resync_checked = 0
        self.assertEqual(n._resync_check(), {"ok": True})
        self.assertEqual(len(calls), 1)
        self.assertIn("2 chip place(s) (p1, p2) do not count my stake statement", calls[0])
        self.assertIn(f"for {nodemod.ISLAND_ACK_STUCK} rounds", calls[0])
        self.assertEqual(n.resync_state()["island"], {"places": ["p1", "p2"], "stuck": nodemod.ISLAND_ACK_STUCK, "statement": 1234, "held": 0})
        # one place only (the other link is gone, or without a chip) whose statement I do NOT hold: nothing (two islands
        # parking each other, or a place without a stake: who is wrong is not known)
        n.links = {la.id: la, lc.id: lc}
        n._resync_checked = 0
        self.assertIsNone(n._resync_check(), "one chip place and a chipless neighbour: no island by acks")
        self.assertIsNone(n.resync_state()["island"])
        # one place whose own statement is TAKEN here while it parks mine: my list is the superset, I am the island (0.175)
        n.ledger.stakes["accA"] = [{"t": 1000, "amount": 7}]
        n._resync_checked = 0
        with open(n._resync_path(), "w") as f:
            json.dump({"t": time.time() - nodemod.RESYNC_MIN_S - 1, "n": 1}, f)
        self.assertEqual(n._resync_check(), {"ok": True})
        self.assertEqual(len(calls), 2)
        self.assertIn("1 chip place(s) (p1) do not count my stake statement", calls[1])
        self.assertEqual(n.resync_state()["island"]["held"], 1)
        del n.ledger.stakes["accA"]
        with open(n._resync_path(), "w") as f:
            json.dump({"t": time.time() - nodemod.RESYNC_MIN_S - 1, "n": 1}, f)
        # both places, but one said «parked» only now: not for a whole round yet
        n.links = {la.id: la, lb.id: lb}
        n.stake_parked_by = {la.id: ("p1", old), lb.id: ("p2", time.time())}
        n._resync_checked = 0
        self.assertIsNone(n._resync_check(), "a fresh «parked» (gossip lag) is not an island yet")
        # both for a round, but the rounds certify: nothing
        n.stake_parked_by = {la.id: ("p1", old), lb.id: ("p2", old)}
        n.rounds.stuck = lambda r=None: nodemod.ISLAND_ACK_STUCK - 1
        n._resync_checked = 0
        self.assertIsNone(n._resync_check(), "rounds certify: the others' view wins anyway, no resync")
        self.assertEqual(len(calls), 2)
        # the first «parked» of a link stays when it repeats (the age counts from the first one)
        n.stake_parked_by = {}
        for _ in range(2):
            n.stake_parked_by.setdefault(la.id, ("p1", old))
        self.assertEqual(n.stake_parked_by[la.id][1], old)

    def test_a_neighbours_ledger_ask_gets_the_fresh_link_pages_once(self):
        n = self.n
        a = FakeLink("A")
        n._ledger_sent[a.id] = ("last", time.time(), None)
        n.rounds.sent_certs[a.peer["id"]] = 300
        n.rounds.sent_hist[a.peer["id"]] = 300
        n.rounds.sent_heal.add(a.peer["id"])
        n._ledger_ask_msg(a, {"type": "ledger_ask"})
        self.assertEqual(n.synced, [(a.id, "wifi")])
        self.assertNotIn(a.id, n._ledger_sent, "the resend window is forgotten: the whole list goes again")
        self.assertNotIn(a.peer["id"], n.rounds.sent_certs)
        self.assertNotIn(a.peer["id"], n.rounds.sent_hist)
        self.assertNotIn(a.peer["id"], n.rounds.sent_heal)
        n._ledger_ask_msg(a, {"type": "ledger_ask"})
        self.assertEqual(len(n.synced), 1, "once in LEDGER_ASK_S per link")
        self.assertTrue(any(e[0] == "resync" and "asked for my ledger again" in e[1] for e in n.events))


class HistoryAsk(unittest.TestCase):
    def setUp(self):
        self.g = genesis()
        self.fake = FakeNode(self.g)
        self.n = NodeStub(self.g, self.fake.data_dir)

    def test_the_recipient_asks_only_a_linked_payer_and_not_more_than_once_in_five_minutes(self):
        n = self.n
        payer, other = SigningKey(), SigningKey()
        q1 = {"from": payer.id, "to": n.account.id, "counter": 3, "amount": 5, "sig": "s1"}
        q2 = {"from": other.id, "to": n.account.id, "counter": 1, "amount": 5, "sig": "s2"}
        n.ledger.waiting = [q1, q2]
        self.assertEqual(n._ask_history_for_waiting(), 0, "nobody linked: nothing asked")
        lp = FakeLink("Payer", account=payer.id)
        n.links = {lp.id: lp}
        self.assertEqual(n._ask_history_for_waiting(), 1)
        self.assertEqual(lp.sent, [{"type": "history_ask", "account": payer.id, "ids": [f"{payer.id}:3"]}])
        self.assertEqual(n._ask_history_for_waiting(), 0, "rate limit per payer")
        n._history_asked_for[payer.id] = 0
        self.assertEqual(n._ask_history_for_waiting(), 1)
        n.ledger.waiting = []
        self.assertEqual(n._ask_history_for_waiting(), 0)

    def test_the_payer_answers_with_its_history_in_pages_for_its_own_account_only(self):
        n = self.n
        l = FakeLink("Recipient")
        n._history_ask_msg(l, {"type": "history_ask", "account": SigningKey().id, "ids": []})
        self.assertEqual(l.sent, [], "not my account: nothing")
        n._history_ask_msg(l, {"type": "history_ask", "account": n.account.id, "ids": []})
        self.assertEqual(l.sent, [], "an unbound purse has no history to send (context is empty)")
        ctx = [{"from": n.account.id, "to": "x", "counter": i, "amount": 1, "sig": str(i)} for i in range(7)]
        n.ledger.context = lambda q: list(ctx)
        n._history_asked = {}
        with unittest.mock.patch.object(nodemod.balance, "LIST_MAX", 3):
            n._history_ask_msg(l, {"type": "history_ask", "account": n.account.id, "ids": []})
        self.assertEqual([h["type"] for h in l.sent], ["ledger", "ledger", "ledger"])
        self.assertEqual(sum(len(h["entries"]) for h in l.sent), 7)
        n._history_ask_msg(l, {"type": "history_ask", "account": n.account.id, "ids": []})
        self.assertEqual(len(l.sent), 3, "once per link in the rate window")


if __name__ == "__main__":
    import unittest.mock  # noqa: F401
    unittest.main()
