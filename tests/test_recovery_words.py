"""Recovery with the 12 words on a fresh device (release checklist R25), scripted on a clean data folder.

The owner has 12 words (mesh/words.py, the desktop derivation BIP39 -> PBKDF2 -> SLIP-0010). The device is lost. On a
clean install the words go into `/api/account/restore` (mesh/words.restore), which writes the account key into
keys.json exactly as this test does with mesh/keystore, and the node starts again with it. The fresh node holds
nothing but the genesis and hears the list from a neighbour. Then:

- the account id is the old one, from the 12 words as well as from the 24 words the app shows (`/api/account/words`);
- the balance comes back from the neighbour's pages, the secure balance after the online check, the bought name from
  the name records; the first payment after the recovery takes the next free number (no double spend of an old one);
- after a network switch (another genesis, same words) it is the same account, with the money of THAT network only:
  receipts of the old network are refused;
- the control: a fresh device that pays BEFORE it synced re-uses an old number; the network records one version,
  proves the double spend and blocks the key (the app must sync before the first payment after a restore).

python -I -X utf8 -m unittest discover -s tests -t . -p test_recovery_words.py
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import keystore, names as N, nameprice, units, words  # noqa: E402
from mesh.balance import Ledger, Rejected, create_genesis, receipt_id  # noqa: E402
from mesh.crypto import Sealer, SigningKey  # noqa: E402

B = units.UNITS_PER_BYTE
ROUND = 10_000
WAGE = 1 * B          # the test network's daily wage of one relay place (the name price counts relay days)


def wage_fn(r0, r1):
    return WAGE * 3 * (r1 - r0) // nameprice.DAY_ROUNDS, 3


def names_of(ledger: Ledger, clock) -> N.Names:
    """A Names instance of one node: fee receipts are checked against that node's ledger (as tests/test_names.py)."""
    def check(q):
        old = ledger.redeemed.get(receipt_id(q))
        if old is None:
            ledger.absorb_list([q])
            old = ledger.redeemed.get(receipt_id(q))
        return old is not None and old["sig"] == q["sig"]
    return N.Names(None, lambda: ledger.network, check, clock, wage_fn=wage_fn, round_fn=lambda t: ROUND)


def owned(names: N.Names, owner: str, now) -> list:
    return sorted(x["name"] for x in names.owned_by(owner, now=now))


def restore_on_fresh_device(folder: str, text: str, cfg: dict) -> SigningKey:
    """What mesh/words.restore does on a clean install: keys.json with a new device key and the account from the words;
    then the node starts and reads it back (keystore.load_or_create)."""
    os.makedirs(folder)
    path = os.path.join(folder, "keys.json")
    account = SigningKey(words.account_seed(words.split(text)))
    keystore.write(path, {"node": SigningKey(), "x": Sealer(), "account": account}, keystore.choose_scheme(cfg), cfg)
    keys, _scheme = keystore.load_or_create(path, cfg)
    assert keys["account"].id == account.id
    return keys["account"]


class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="byte-recovery-")
        self.clock = [1_800_000_000.0]
        self.cfg = {"keys_at_rest": "plain"}   # the scheme at rest is keystore's business (tests/test_keystore.py)
        self.text = " ".join(words.generate())  # the owner's 12 words
        self.A = SigningKey(words.account_seed(words.split(self.text)))
        self.P, self.C = SigningKey(), SigningKey()
        self.g = create_genesis("recovery-test | units:8", [[self.A.id, 50 * B], [self.P.id, 1000 * B]])
        self.LA, self.LP, self.LC = (self.node(k) for k in (self.A, self.P, self.C))
        # life on the old device: A pays C, P pays A, A buys a name
        q1 = self.LA.pay(self.C.id, 7 * B)
        self.LC.accept(q1, online=True)
        self.LP.absorb_list([q1])
        q2 = self.LP.pay(self.A.id, 30 * B)
        self.LA.accept(q2, online=True)
        self.LC.absorb_list([q2])
        self.names_old = names_of(self.LA, lambda: self.clock[0])
        self.name = "recovered-wallet"
        fee = self.LA.pay(N.FEE_TO, self.names_old.price(self.name, self.A.id, now=self.clock[0]))
        for L in (self.LP, self.LC):
            L.absorb_list([fee])
        self.claim = N.sign_record(self.A, "claim", self.name, fee=fee, t=int(self.clock[0]))
        self.assertEqual(self.names_old.add(self.claim), "new")
        self.assertIn(self.name, owned(self.names_old, self.A.id, self.clock[0]))
        self.assertEqual(self.LA.balance(), 50 * B - 7 * B + 30 * B - fee["amount"])
        self.assertEqual(self.LA.counter, 2)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def node(self, k: SigningKey) -> Ledger:
        L = Ledger(self.g, k, bindings={})
        L.clock = lambda: self.clock[0]
        return L

    def test_1_fresh_device_gets_account_balance_and_name_back(self):
        account = restore_on_fresh_device(os.path.join(self.tmp, "fresh"), self.text, self.cfg)
        self.assertEqual(account.id, self.A.id, "the 12 words give the old account")
        twenty_four = " ".join(words.words_of_seed(self.A.raw()))   # what /api/account/words shows on the old device
        self.assertEqual(SigningKey(words.account_seed(words.split(twenty_four))).id, self.A.id, "the 24 words too")
        # the fresh node: nothing but the genesis, then the neighbour's pages (the order Ledger.pages gives them)
        fresh = self.node(account)
        self.assertEqual(fresh.balance(), 50 * B, "a clean install knows only the genesis")
        for page in self.LP.pages(3):
            fresh.absorb_list(page)
        self.assertEqual(fresh.balance(), self.LA.balance(), "the listed balance is back")
        self.assertEqual(fresh.digest(), self.LA.digest(), "the same list as the old device")
        self.assertLess(fresh.available(), self.LA.available(), "money heard by gossip is not secure yet")
        fresh.check_waiting(online=True)   # the online check (no confirmers in this network)
        self.assertEqual(fresh.available(), self.LA.available(), "the secure balance is back after the online check")
        # the first payment after the recovery: the next free number, no old number is re-used
        q = fresh.pay(self.C.id, 1 * B)
        self.assertEqual(q["counter"], self.LA.counter, "continues where the old device stopped")
        self.assertEqual(self.LP.absorb_list([q]), {"new": 1, "conflicts": 0})
        self.assertFalse(self.LP.is_blocked(self.A.id))
        # the name: folded again from the records a neighbour holds
        fresh_names = names_of(fresh, lambda: self.clock[0])
        for r in self.names_old.all_records():
            fresh_names.add(r)
        self.assertEqual(owned(fresh_names, self.A.id, self.clock[0]), owned(self.names_old, self.A.id, self.clock[0]))
        self.assertEqual(owned(fresh_names, self.A.id, self.clock[0]), [self.name])
        self.assertEqual(fresh_names.state(self.name, now=self.clock[0])["owner"], self.A.id)

    def test_2_network_switch_same_words_same_account_money_of_that_network_only(self):
        account = restore_on_fresh_device(os.path.join(self.tmp, "fresh2"), self.text, self.cfg)
        g2 = create_genesis("recovery-test-two | units:8", [[account.id, 5 * B], [self.P.id, 10 * B]])
        self.assertNotEqual(g2["network"], self.g["network"])
        other = Ledger(g2, account, bindings={})
        self.assertEqual(other.k.id, self.A.id, "the same account on the other network")
        self.assertEqual(other.balance(), 5 * B, "only the money of this network")
        old_pages = self.LP.pages(50)
        self.assertEqual(other.absorb_list(old_pages[0])["new"], 0, "receipts of the old network are refused")
        q = self.LP.pay(self.A.id, 2 * B)
        with self.assertRaises(Rejected) as cm:
            other.accept(q, online=True)
        self.assertEqual(cm.exception.reason, "network")
        self.assertEqual(other.balance(), 5 * B)
        # the old network still has the old balance for the same key
        self.LA.accept(q, online=True)
        self.assertEqual(self.LA.balance(), 50 * B - 7 * B + 30 * B - self.claim["fee"]["amount"] + 2 * B)

    def test_3_control_paying_before_the_sync_reuses_a_number_and_is_blocked(self):
        account = restore_on_fresh_device(os.path.join(self.tmp, "fresh3"), self.text, self.cfg)
        hasty = self.node(account)   # knows the genesis only, pays at once
        dup = hasty.pay(self.C.id, 1 * B)
        self.assertEqual(dup["counter"], 0, "an old number, used again")
        r = self.LP.absorb_list([dup])
        self.assertEqual((r["new"], r["conflicts"]), (0, 1))
        self.assertTrue(self.LP.is_blocked(self.A.id), "the network proves the double spend and blocks the key")
        self.assertEqual(self.LP.balance(self.A.id), self.LA.balance(), "nothing already recorded is reversed")


if __name__ == "__main__":
    unittest.main()
