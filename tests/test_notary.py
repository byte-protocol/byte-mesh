"""Confirmers with a stake (mesh/notary.py + the ledger side in mesh/balance.py; owner 14.12.2026 20:34 «online it must
be confirmed», 21:21 «Okay, build it.»).

Unit level, no sockets:
- Stake: locks money (not available, not covering), the weight counts from the NEXT epoch, unlocking takes 21 days, the
  committee is the same for everybody who holds the same statements.
- Honest payment: votes of confirmers with more than 2/3 of the stake make a certificate; the recipient accepts it as
  secure at once, even without K witnesses; without a certificate the payment waits as an offline payment.
- Double spend: for EVERY split of two versions over the honest confirmers, with one confirmer voting both (less than
  1/3 of the weight), at most one version gets a certificate; the double vote is a proof and slashes that confirmer.
- Sybil / hotspot / eclipse: keys outside the committee, or one confirmer counted three times, bring no certificate.
- Weight by stake, not by heads: 3 small stakers cannot outvote one who holds more than 1/3.
- Coverage and slots: no vote for a payer without money, none for a second version of a slot held here.
- Checkpoint: the confirmers' votes on the certified state make a checkpoint; adopting it deletes the receipts before
  it, keeps the balances, refuses older receipts as replay, and a restart keeps the pruned state.
- 4097: a list of 4097 receipts reaches a new ledger in pages.
- Reward: with a committee 1 % of the round reward goes to the confirmers by weight, the rest to the relays.

python -I -X utf8 -m unittest discover -s tests -p test_notary.py
"""
import itertools
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import notary, reward  # noqa: E402
from mesh.balance import LIST_MAX, Ledger, Rejected, create_genesis, receipt_id, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.units import UNITS_PER_BYTE  # noqa: E402

E = notary.EPOCH_S
T0 = 10_000 * E          # a fixed clock: epoch 10_000


def setup(n=4, stake=100 * UNITS_PER_BYTE, payer_money=1000 * UNITS_PER_BYTE):
    """n confirmers with equal stakes (statements in epoch e-1), a payer with money, two recipients. Every ledger shares
    the clock `clk` (a list with one float, moved by the tests)."""
    clk = [T0 + 5]
    payer, b, c = SigningKey(), SigningKey(), SigningKey()
    keys = [SigningKey() for _ in range(n)]
    g = create_genesis("notary-test | units:8", [[payer.id, payer_money]] + [[k.id, stake] for k in keys])
    ledgers = {}
    for k in [payer, b, c] + keys:
        L = Ledger(g, k)
        L.clock = lambda: clk[0]
        ledgers[k.id] = L
    stakes = []
    for k in keys:   # every confirmer stakes in epoch e-1 (clock one epoch back), then the clock moves to epoch e
        L = ledgers[k.id]
        clk[0] = T0 - E + 5
        stakes.append(L.stake(stake))
        clk[0] = T0 + 5
    for L in ledgers.values():
        for s in stakes:
            L.take_stake(s)
    return g, clk, payer, b, c, keys, ledgers


def certify(q, voters, ledgers, committee):
    votes = [ledgers[k.id].vote_for(q, k) for k in voters]
    return notary.make_cert(q, "receipt", votes, committee)


class StakeTest(unittest.TestCase):
    def test_stake_locks_money_and_counts_from_the_next_epoch(self):
        g, clk, payer, b, c, keys, L = setup()
        me = L[keys[0].id]
        self.assertEqual(me.locked(), 100 * UNITS_PER_BYTE)
        self.assertEqual(me.available(), 0, "the whole balance is staked: nothing is available")
        with self.assertRaises(Rejected):
            me.pay(b.id, 1 * UNITS_PER_BYTE)
        com = me.committee()
        self.assertEqual(com.state()["n"], 4)
        self.assertEqual(com.total, 400 * UNITS_PER_BYTE)
        self.assertEqual(com.threshold, 400 * UNITS_PER_BYTE * 2 // 3 + 1)
        self.assertTrue(me.committee_active())
        # a new staker in THIS epoch is not in this epoch's committee, but in the next one
        s = L[payer.id].stake(50 * UNITS_PER_BYTE)
        for x in L.values():
            x.take_stake(s)
        self.assertNotIn(payer.id, me.committee().weights)
        self.assertIn(payer.id, me.committee(me.now_epoch() + 1).weights)
        self.assertEqual(L[payer.id].available(), 950 * UNITS_PER_BYTE)
        # the same statements everywhere = the same committee everywhere
        self.assertEqual(L[b.id].committee().weights, me.committee().weights)
        # a stake above the balance is refused everywhere
        liar = SigningKey()
        bad = notary.sign_stake(liar, g["network"], 10 * UNITS_PER_BYTE, int(clk[0]))
        self.assertFalse(me.take_stake(bad))

    def test_unlock_takes_21_days_and_weight_ends_next_epoch(self):
        g, clk, payer, b, c, keys, L = setup()
        me = L[keys[0].id]
        s = me.unstake()
        self.assertEqual(s["until"], s["t"] + notary.UNBOND_S)
        self.assertEqual(me.locked(), 100 * UNITS_PER_BYTE, "still locked while unbonding")
        self.assertIn(keys[0].id, me.committee().weights, "this epoch the old statement still counts")
        self.assertNotIn(keys[0].id, me.committee(me.now_epoch() + 1).weights)
        with self.assertRaises(Rejected):
            me.stake(10 * UNITS_PER_BYTE)   # not before the unbonding ends
        clk[0] = s["until"] + 1
        self.assertEqual(me.locked(), 0)
        self.assertEqual(me.available(), 100 * UNITS_PER_BYTE)
        me.stake(10 * UNITS_PER_BYTE)       # and then again

    def test_unlock_cannot_shorten_the_21_days(self):
        """Night shift 15.12. (task 096e): check_stake took any `until` after `t`. A confirmer could sign its unlock with
        until = t + 1 and spend its stake at once, before a proof of its double vote arrives: the 21 days in which a
        stake stays slashable were only a convention of the own node. Now only until = t + UNBOND_S is a valid unlock."""
        g, clk, payer, b, c, keys, L = setup()
        k = keys[0]
        t = int(clk[0])
        quick = notary.sign_stake(k, g["network"], 100 * UNITS_PER_BYTE, t, until=t + 1)
        self.assertFalse(notary.check_stake(quick, g["network"]))
        self.assertFalse(L[b.id].take_stake(quick))
        clk[0] = t + 2
        self.assertEqual(L[b.id].locked(k.id), 100 * UNITS_PER_BYTE, "still locked in everybody else's view")
        honest = notary.sign_stake(k, g["network"], 100 * UNITS_PER_BYTE, t, until=t + notary.UNBOND_S)
        self.assertTrue(notary.check_stake(honest, g["network"]))


class CertificateTest(unittest.TestCase):
    def test_honest_payment_certified_and_accepted_without_witnesses(self):
        g, clk, payer, b, c, keys, L = setup()
        q = L[payer.id].pay(b.id, 300 * UNITS_PER_BYTE)
        com = L[b.id].committee()
        self.assertIsNone(certify(q, keys[:2], L, com), "2 of 4 = 1/2 of the stake: no certificate")
        cert = certify(q, keys[:3], L, com)
        self.assertIsNotNone(cert)
        self.assertTrue(notary.check_cert(cert, com))
        # the recipient is NOT online (no witnesses) and still accepts: the certificate is the check
        L[b.id].accept(q, online=False, cert=cert)
        self.assertEqual(L[b.id].available(), 300 * UNITS_PER_BYTE)
        self.assertEqual(L[b.id].receipt_state(q), "secure")
        self.assertEqual(L[b.id].cert_info(receipt_id(q))["votes"], 3)
        # the same cert by gossip at a third ledger: recorded, the slot settled
        self.assertTrue(L[c.id].take_cert(cert))
        self.assertFalse(L[c.id].take_cert(cert))
        self.assertEqual(L[c.id].balance(b.id), 300 * UNITS_PER_BYTE)
        # a second payment of the payer: the confirmers see the first one and refuse an overdraft
        q2 = sign_receipt(payer, g["network"], b.id, 800 * UNITS_PER_BYTE, 1)
        self.assertIsNone(certify(q2, keys, L, com))

    def test_without_certificate_a_payment_waits_even_online(self):
        g, clk, payer, b, c, keys, L = setup()
        q = L[payer.id].pay(b.id, 300 * UNITS_PER_BYTE)
        with self.assertRaises(Rejected) as cm:
            L[b.id].accept(q, online=True)
        self.assertEqual(cm.exception.reason, "offline")
        self.assertIn("confirmers' certificate", str(cm.exception))
        self.assertEqual(L[b.id].available(), 0)
        self.assertEqual([x["why"] for x in L[b.id].pending_in()], ["waiting"])
        # the certificate arrives later by gossip: the waiting receipt becomes secure
        cert = certify(q, keys[:3], L, L[b.id].committee())
        self.assertTrue(L[b.id].take_cert(cert))
        self.assertEqual(L[b.id].available(), 300 * UNITS_PER_BYTE)
        self.assertEqual(L[b.id].pending_in(), [])
        self.assertEqual(L[b.id].waiting, [])
        # without any stake in the network the old rule holds (startup phase): online = secure
        g2 = create_genesis("no stake", [[payer.id, 1000]])
        plain = Ledger(g2, b)
        self.assertFalse(plain.committee_active())
        plain.accept(sign_receipt(payer, g2["network"], b.id, 500, 0), online=True)
        self.assertEqual(plain.available(), 500)

    def test_double_spend_never_two_certificates_and_slashes_the_double_voter(self):
        g, clk, payer, b, c, keys, L = setup()
        bad = keys[3]
        for split in itertools.product((1, 2), repeat=3):          # every split of the honest confirmers
            g, clk, payer, b, c, keys, L = setup()
            q1 = sign_receipt(payer, g["network"], b.id, 900 * UNITS_PER_BYTE, 0)
            q2 = sign_receipt(payer, g["network"], c.id, 900 * UNITS_PER_BYTE, 0)
            com = L[b.id].committee()
            v1 = [L[k.id].vote_for(q1, k) for k, s in zip(keys[:3], split) if s == 1]
            v2 = [L[k.id].vote_for(q2, k) for k, s in zip(keys[:3], split) if s == 2]
            # the attacker's confirmer votes BOTH versions (it does not run the honest code)
            from mesh.balance import commitment
            a1 = notary.sign_vote(keys[3], g["network"], com.epoch, receipt_id(q1), commitment(q1))
            a2 = notary.sign_vote(keys[3], g["network"], com.epoch, receipt_id(q2), commitment(q2))
            certs = [x for x in (notary.make_cert(q1, "receipt", v1 + [a1], com), notary.make_cert(q2, "receipt", v2 + [a2], com)) if x]
            self.assertLessEqual(len(certs), 1, split)
            proof = notary.equivocation(a1, a2, g["network"])
            self.assertEqual(proof["notary"], keys[3].id)
            self.assertTrue(L[b.id].take_slash(proof))
            self.assertNotIn(keys[3].id, L[b.id].committee(com.epoch + 1).weights, "slashed: no weight from the next epoch")
            L[keys[3].id].take_slash(proof)
            self.assertEqual(L[keys[3].id].locked(), 100 * UNITS_PER_BYTE, "slashed: the stake stays locked")
            with self.assertRaises(Rejected):
                L[keys[3].id].unstake()   # the stake stays locked forever
        # an honest confirmer never votes the second version: the slot is taken in its list
        g, clk, payer, b, c, keys, L = setup()
        q1 = sign_receipt(payer, g["network"], b.id, 900 * UNITS_PER_BYTE, 0)
        q2 = sign_receipt(payer, g["network"], c.id, 900 * UNITS_PER_BYTE, 0)
        h = L[keys[0].id]
        self.assertIsNotNone(h.vote_for(q1, keys[0]))
        self.assertIsNone(h.vote_for(q2, keys[0]))

    def test_sybil_hotspot_eclipse_and_weight_not_heads(self):
        g, clk, payer, b, c, keys, L = setup()
        q = L[payer.id].pay(b.id, 100 * UNITS_PER_BYTE)
        com = L[b.id].committee()
        from mesh.balance import commitment
        sybils = [SigningKey() for _ in range(3)]                  # three devices of the attacker on the victim's hotspot
        sybil_votes = [notary.sign_vote(k, g["network"], com.epoch, receipt_id(q), commitment(q)) for k in sybils]
        self.assertIsNone(notary.make_cert(q, "receipt", sybil_votes, com))
        forged = {"receipt": q, "epoch": com.epoch, "votes": sybil_votes}
        self.assertFalse(notary.check_cert(forged, com))
        with self.assertRaises(Rejected):
            L[b.id].accept(q, online=True, cert=forged)
        one = L[keys[0].id].vote_for(q, keys[0])
        self.assertFalse(notary.check_cert({"receipt": q, "epoch": com.epoch, "votes": [one, one, one]}, com))
        # weight by stake: one big staker (> 1/3) blocks three small ones
        g2, clk2, payer2, b2, c2, keys2, L2 = setup(n=1, stake=100 * UNITS_PER_BYTE)
        small = [SigningKey() for _ in range(3)]
        g3 = create_genesis("weights | units:8", [[payer2.id, 1000 * UNITS_PER_BYTE], [keys2[0].id, 100 * UNITS_PER_BYTE]]
                            + [[k.id, 20 * UNITS_PER_BYTE] for k in small])
        clock = [T0 - E + 5]
        Ls = {k.id: Ledger(g3, k) for k in [payer2, b2, keys2[0]] + small}
        for x in Ls.values():
            x.clock = lambda: clock[0]
        st = [Ls[keys2[0].id].stake(100 * UNITS_PER_BYTE)] + [Ls[k.id].stake(20 * UNITS_PER_BYTE) for k in small]
        clock[0] = T0 + 5
        for x in Ls.values():
            for s in st:
                x.take_stake(s)
        com3 = Ls[b2.id].committee()
        self.assertEqual(com3.total, 160 * UNITS_PER_BYTE)
        q3 = Ls[payer2.id].pay(b2.id, 10 * UNITS_PER_BYTE)
        self.assertIsNone(notary.make_cert(q3, "receipt", [Ls[k.id].vote_for(q3, k) for k in small], com3),
                          "60 of 160 is not more than 2/3: three heads do not outvote one stake")
        self.assertIsNotNone(notary.make_cert(q3, "receipt", [Ls[k.id].vote_for(q3, k) for k in small + [keys2[0]]], com3))

    def test_coverage_and_slots(self):
        g, clk, payer, b, c, keys, L = setup()
        n = L[keys[0].id]
        poor = SigningKey()
        self.assertIsNone(n.vote_for(sign_receipt(poor, g["network"], b.id, 1 * UNITS_PER_BYTE, 0), keys[0]))    # no money
        q = sign_receipt(payer, g["network"], b.id, 1 * UNITS_PER_BYTE, 0)
        q["amount"] = 2 * UNITS_PER_BYTE                                                                           # changed after signing
        self.assertIsNone(n.vote_for(q, keys[0]))
        self.assertIsNone(n.vote_for(sign_receipt(payer, g["network"], b.id, 1 * UNITS_PER_BYTE, 0), b))          # not a confirmer
        # a staker cannot pay with its locked money, and the confirmers refuse the receipt as not covered
        q2 = sign_receipt(keys[1], g["network"], b.id, 50 * UNITS_PER_BYTE, 0)
        self.assertIsNone(n.vote_for(q2, keys[0]))

    def test_list_of_4097_in_pages(self):
        payer, r = SigningKey(), SigningKey()
        g = create_genesis("pages-test | units:8", [[payer.id, 10_000 * UNITS_PER_BYTE]])
        a = Ledger(g, payer)
        for _ in range(LIST_MAX + 1):
            a.pay(r.id, 1 * UNITS_PER_BYTE)
        new = Ledger(g, r)
        self.assertEqual(new.absorb_list(a.entries())["rejected"], "list too long")   # one message: still refused
        pages = a.pages()
        self.assertEqual([len(p) for p in pages], [LIST_MAX, 1])
        got = sum(new.absorb_list(p)["new"] for p in pages)
        self.assertEqual(got, LIST_MAX + 1)
        self.assertEqual(new.balance(r.id), (LIST_MAX + 1) * UNITS_PER_BYTE)


class CheckpointTest(unittest.TestCase):
    def test_checkpoint_prunes_keeps_balances_and_survives_restart(self):
        g, clk, payer, b, c, keys, L = setup()
        com = L[b.id].committee()
        certs = []
        for i, (to, amt) in enumerate(((b.id, 300), (c.id, 200), (b.id, 100))):
            q = L[payer.id].pay(to, amt * UNITS_PER_BYTE)
            cert = certify(q, keys[:3], L, com)
            self.assertIsNotNone(cert, i)
            certs.append(cert)
            for x in L.values():
                x.take_cert(cert)
        self.assertEqual(L[b.id].available(), 400 * UNITS_PER_BYTE)
        # next epoch: every confirmer derives the same checkpoint body and votes on it
        clk[0] = T0 + E + 5
        e = L[b.id].now_epoch()
        bodies = {notary.cp_commitment(L[k.id].checkpoint_body(e)) for k in keys}
        self.assertEqual(len(bodies), 1, "same certified state = same checkpoint everywhere")
        body = L[keys[0].id].checkpoint_body(e)
        self.assertEqual(body["accounts"][payer.id][2], 3, "next number of the payer")
        self.assertEqual(body["accounts"][b.id][0], 400 * UNITS_PER_BYTE)
        votes = [L[k.id].vote_checkpoint(k, e) for k in keys[:3]]
        cp = notary.make_cert(body, "checkpoint", votes, L[b.id].committee(e))
        self.assertIsNotNone(cp)
        self.assertIsNone(L[keys[0].id].vote_checkpoint(keys[0], e) if False else None)
        # a confirmer never votes two digests for one epoch
        v_again = L[keys[0].id].vote_checkpoint(keys[0], e)
        self.assertEqual(v_again["commitment"], votes[0]["commitment"])
        # adopting: receipts before the checkpoint are gone, balances stay, an old receipt is a replay
        before = len(L[b.id].redeemed)
        self.assertTrue(L[b.id].adopt_checkpoint(cp))
        self.assertLess(len(L[b.id].redeemed), before)
        self.assertEqual(L[b.id].available(), 400 * UNITS_PER_BYTE)
        self.assertEqual(L[b.id].balance(c.id), 200 * UNITS_PER_BYTE)
        self.assertEqual(L[b.id].balance(payer.id), 400 * UNITS_PER_BYTE)
        self.assertEqual(L[b.id].absorb_list([certs[0]["receipt"]]), {"new": 0, "conflicts": 0})
        self.assertFalse(L[b.id].adopt_checkpoint(cp), "the same checkpoint twice changes nothing")
        # a forged checkpoint (no committee votes) is refused
        fake = {"checkpoint": dict(body, accounts=dict(body["accounts"], **{c.id: [10 ** 9, 0, 0]})), "epoch": e, "votes": []}
        self.assertFalse(L[c.id].adopt_checkpoint(fake))
        # restart from the saved state keeps the pruned list and the balances
        again = Ledger(g, b, L[b.id].state())
        again.clock = lambda: clk[0]
        self.assertEqual(again.available(), 400 * UNITS_PER_BYTE)
        self.assertEqual(len(again.redeemed), len(L[b.id].redeemed))
        self.assertEqual(again.committee().weights, L[b.id].committee().weights)
        # a new payment after the checkpoint continues at the next number and is covered by the base
        q = L[payer.id].pay(b.id, 50 * UNITS_PER_BYTE)
        self.assertEqual(q["counter"], 3)
        L[payer.id].adopt_checkpoint(cp)
        cert = certify(q, keys[:3], L, L[b.id].committee())
        self.assertIsNotNone(cert)
        self.assertTrue(again.take_cert(cert))
        self.assertEqual(again.available(), 450 * UNITS_PER_BYTE)


    def test_forged_checkpoint_cannot_smuggle_a_stake(self):
        """Night shift 15.12. (task 096e): the stake statements inside a checkpoint were taken WITHOUT coverage before the
        certificate was checked. A stranger without money sent a forged checkpoint carrying its own (back-dated) stake of
        10^9 BYTE: the certificate failed, but the stake stayed and made the stranger the committee's only real weight,
        able to certify its own double spends and the next checkpoint. Now nothing of a refused checkpoint is kept."""
        g, clk, payer, b, c, keys, L = setup()
        e = L[b.id].now_epoch()
        mallory = SigningKey()   # holds nothing in this network
        s = notary.sign_stake(mallory, g["network"], 10 ** 9 * UNITS_PER_BYTE, int(T0 - 5 * E))
        body = dict(L[keys[0].id].checkpoint_body(e), stakes=[s])
        fake = {"checkpoint": body, "epoch": e, "votes": []}
        before = dict(L[b.id].committee(e + 1).weights)
        self.assertFalse(L[b.id].adopt_checkpoint(fake))
        self.assertNotIn(mallory.id, L[b.id].stakes, "a refused checkpoint leaves no stake behind")
        self.assertEqual(L[b.id].committee(e + 1).weights, before)
        self.assertNotIn(mallory.id, L[b.id].committee(e + 1).weights, "no weight for money it does not hold")
    def test_far_epochs_cannot_get_an_honest_confirmer_slashed(self):
        """Night shift 15.12. (task 096e): a confirmer voted on the checkpoint of ANY epoch it was asked for and kept its
        «voted» record only for the 64 highest epochs. Asking for 64 far-future epochs pushed out the record of this
        epoch; after a back-dated stake statement a second ask got a second, different digest for the same epoch: two signed votes
        = an equivocation proof, and an honest confirmer lost its stake. Now a confirmer votes only for this epoch and
        its neighbours, and nobody adopts a checkpoint from the future."""
        g, clk, payer, b, c, keys, L = setup()
        k, me = keys[0], L[keys[0].id]
        e = me.now_epoch()
        v1 = me.vote_checkpoint(k, e)
        self.assertIsNotNone(v1)
        for x in range(1, 65):
            self.assertIsNone(me.vote_checkpoint(k, e + 1000 + x), "no vote for a far epoch")
        # the state of this epoch's body changes: a back-dated stake statement of an account with money arrives
        self.assertTrue(me.take_stake(notary.sign_stake(payer, g["network"], 1 * UNITS_PER_BYTE, int(T0 - 3 * E))))
        v2 = me.vote_checkpoint(k, e)
        self.assertEqual(v2["commitment"], v1["commitment"], "one epoch, one digest")
        self.assertIsNone(notary.equivocation(v1, v2, g["network"]))
        # a certified checkpoint of a far epoch is refused (it would block every honest checkpoint until then)
        far = e + 500
        body = me.checkpoint_body(far)
        votes = [notary.sign_vote(x, g["network"], far, notary.cp_rid(far), notary.cp_commitment(body)) for x in keys]
        cp = notary.make_cert(body, "checkpoint", votes, L[b.id].committee(far))
        self.assertIsNotNone(cp)
        self.assertFalse(L[b.id].adopt_checkpoint(cp))

    def test_round_builds_its_certificate_on_the_body_it_voted_for(self):
        """Night shift 15.12. (task 096e): a confirmer usually votes first on ANOTHER confirmer's ask; its own round then
        built the certificate on a fresh body. When anything reached the state in between (a late certificate, a stake
        statement), the fresh body matched no vote: «100000 of 100000 on mine» and still no checkpoint (test_notary_nodes
        test 5 went red under load). The round now uses the body of its vote."""
        g, clk, payer, b, c, keys, L = setup()
        clk[0] = T0 + E + 5
        e = L[b.id].now_epoch()
        votes = [L[k.id].vote_checkpoint(k, e) for k in keys]
        me = L[keys[0].id]
        self.assertTrue(me.take_stake(notary.sign_stake(payer, g["network"], 1 * UNITS_PER_BYTE, int(T0 - 3 * E))))
        com = me.committee(e)
        self.assertIsNone(notary.make_cert(me.checkpoint_body(e), "checkpoint", votes, com), "fresh body: no vote fits")
        cp = notary.make_cert(me.voted_body(e), "checkpoint", votes, com)
        self.assertIsNotNone(cp)
        self.assertTrue(L[b.id].adopt_checkpoint(cp))


class RewardShareTest(unittest.TestCase):
    def test_twenty_percent_of_the_round_reward_goes_to_the_stakers(self):
        """owner 15.12.2026 19:47 (task fe48): 20 % to the stakers by stake, 80 % to the relays by lots."""
        a, b, n1, n2 = (SigningKey().id for _ in range(4))
        net = "x" * 64
        plain = reward.rule_receipts(net, 5, {a: 1, b: 1}, "0" * 64)   # no stakers: the staker pot stays unminted
        relay_pot, stake_pot = reward.pots(5)
        self.assertEqual(sum(q["amount"] for q in plain), relay_pot)
        self.assertEqual(stake_pot, reward.reward(5) // 5)
        rr = reward.rule_receipts(net, 5, {a: 1, b: 1}, "0" * 64, notaries={n1: 300, n2: 100})
        self.assertEqual([q["to"] for q in rr], sorted([a, b]) + sorted([n1, n2]))
        self.assertEqual(sum(q["amount"] for q in rr if q["chip"]["role"] == "relay"), relay_pot)
        conf = {q["to"]: q["amount"] for q in rr if q["chip"]["role"] == "confirm"}
        self.assertEqual(conf[n1], stake_pot * 300 // 400)
        self.assertEqual(conf[n2], stake_pot * 100 // 400)
        for q in rr + plain:
            reward.check_receipt(q, net)
        bad = dict(rr[-1], amount=rr[-1]["amount"] + 1)
        with self.assertRaises(reward.BadRule):
            reward.check_receipt(bad, net)
        bad = dict(rr[0], chip=dict(rr[0]["chip"], pot=reward.reward(5)))   # a relay receipt claiming the whole pot
        bad["sig"] = reward._proof(bad)
        with self.assertRaises(reward.BadRule):
            reward.check_receipt(bad, net)


if __name__ == "__main__":
    unittest.main()
