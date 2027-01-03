"""The bundled start block is pinned (release checklist R05/R06, the way Bitcoin Core asserts its genesis hash in code).

The block `mesh/mainnet_genesis.json` is what every build of this version starts on. Its network id already commits to
the whole name (start moment, headline, every rule tag) and the one-time issuer key; the canonical hash below commits to
every field of the file. Both are written here as constants: the block changes only together with this test, in one
commit, on purpose. The public link key is the third mark every build shares (`network.PUBLIC_JOIN_KEY`), the version
number (`update.APP_VERSION_NAME`, release checklist R05) the fourth: a version bump is a deliberate commit that changes
the constant here too, never a side effect.

Until the freeze the pinned block is a dress rehearsal (its headline says so); the freeze commit cuts the real block and
replaces the three constants, nothing else in this file. Print the values of the bundled block:

    python -I -X utf8 tests/test_genesis_pin.py --print

python -I -X utf8 -m unittest discover -s tests -p test_genesis_pin.py
"""
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import fairnet, network, reward, units, update  # noqa: E402

# --- the pin: change only in a commit that changes the block itself ---------------------------------------------------
PINNED_NETWORK = "c7b166c0a02c2e7a9c05a993077128ab7ac2cde64334cc595fd1245ada524e4f"
PINNED_START = 1798749000                          # 2026-12-31T20:30:00Z (dress rehearsal 10, task 0d72; the real start is not cut yet)
PINNED_HASH = "7fc95347ce448ccee90dcdbe09e210facb5a1ade6d4074066d850175322322c0"
PINNED_LINK_KEY = "05474513a2548da0a7f4891f121e0d7e391bd735d21334e5d3b5371655669bbe"
PINNED_VERSION = "0.185"                           # main line (0.144 = publication tree 30.12.2026, tag v0.144); bump = change here too
# ----------------------------------------------------------------------------------------------------------------------


def canonical_hash(g: dict) -> str:
    """sha256 over the block in canonical JSON (sorted keys, no spaces, UTF-8): independent of the file's formatting."""
    return hashlib.sha256(json.dumps(g, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def bundled() -> dict:
    with open(network.MAIN_FILE, encoding="utf-8") as f:
        return json.load(f)


class GenesisPin(unittest.TestCase):
    def test_network_id_and_hash_are_pinned(self):
        g = bundled()
        self.assertEqual(g["network"], PINNED_NETWORK, "the bundled block is not the pinned one: freeze commit or a slip?")
        self.assertEqual(g["start"], PINNED_START)
        self.assertEqual(canonical_hash(g), PINNED_HASH, "a field of the block changed without its pin")
        self.assertEqual(network.PUBLIC_JOIN_KEY, PINNED_LINK_KEY)

    def test_the_version_number_is_pinned(self):
        """R05: the version every build carries is a frozen mark, like the block and the link key."""
        self.assertEqual(update.APP_VERSION_NAME, PINNED_VERSION, "version bumped without its pin (or the pin without the bump)")
        self.assertEqual(update.APP_VERSION, update.version_code(PINNED_VERSION))

    def test_the_block_is_a_fair_main_block_that_passes_every_check(self):
        g = bundled()
        fairnet.check(g)                                     # signatures, network id, name = date + headline + tags
        self.assertTrue(network.is_main(g))
        self.assertEqual(g["kind"], "fair")
        self.assertEqual(g["allocation"], [], "nothing to anyone: the rule mints from round 0")
        self.assertNotIn("dev", g)
        self.assertEqual(network.label(g), "BYTE mainnet")

    def test_the_name_carries_the_start_moment_and_every_rule(self):
        g = bundled()
        parts = [p.strip() for p in g["name"].split("|")]
        self.assertEqual(parts[0], "BYTE")
        self.assertEqual(parts[1], fairnet._iso(g["start"]))
        self.assertEqual(parts[2], g["headline"])
        tags = set(parts[3:])
        for tag in ("payout:whole", "lot:place", "seed:chip", "stake:live", "units:8", "commit:node", "pay:traffic",
                    "fees:work", "committee:body", units.supply_tag(units.SUPPLY_HALVING)):
            self.assertIn(tag, tags, f"rule tag {tag} missing from the block")
        # the constants the block names agree with the rule its tag selects
        s = reward.schedule(units.scale(fairnet.decimals(g)), fairnet.supply(g))
        self.assertEqual(g["units_per_byte"], s["units_per_byte"])
        self.assertEqual(g["round_reward"], s["round_reward"])
        self.assertEqual(g["halving_rounds"], s["halving_rounds"])
        self.assertEqual(g["round_s"], s["round_s"])
        self.assertEqual(g.get("max_supply"), s["total"])
        self.assertEqual(g.get("tail_reward"), s.get("tail_reward"))

    def test_the_network_id_commits_to_name_and_issuer(self):
        g = bundled()
        from mesh.crypto import sha
        self.assertEqual(sha(b"BYTE-network", g["name"].encode(), bytes.fromhex(g["issuer"])).hex(), g["network"])
        other = dict(g, name=g["name"].replace("fees:work", "fees:none"))   # one tag changed = another network
        self.assertNotEqual(sha(b"BYTE-network", other["name"].encode(), bytes.fromhex(other["issuer"])).hex(), g["network"])
        self.assertNotEqual(canonical_hash(other), PINNED_HASH)


if __name__ == "__main__":
    if "--print" in sys.argv:
        g = bundled()
        print(f'PINNED_NETWORK = "{g["network"]}"')
        print(f'PINNED_START = {g["start"]}                          # {fairnet._iso(g["start"])}')
        print(f'PINNED_HASH = "{canonical_hash(g)}"')
        print(f'PINNED_LINK_KEY = "{network.PUBLIC_JOIN_KEY}"')
        print(f'PINNED_VERSION = "{update.APP_VERSION_NAME}"')
    else:
        unittest.main()
